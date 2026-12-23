#!/usr/bin/env python3
"""Pure-source/static-receipt controls; no compiler, gate or subject execution."""
from __future__ import annotations

import argparse
import ast
import builtins
import copy
import io
import hashlib
import json
from pathlib import Path
import sys
import symtable
import struct
import stat
import tempfile
import tarfile
import unittest

if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
    raise SystemExit("Use a fresh python -I -S -B process")
if sys.flags.optimize or not __debug__:
    raise SystemExit("Source controls require assertions")

ROOT = Path(__file__).resolve().parents[1]
ACTUAL_EXECUTION_EVENTS = []
FORBIDDEN = {"subprocess.Popen", "ctypes.dlopen", "ctypes.call_function",
             "os.system", "os.fork", "os.forkpty", "os.posix_spawn",
             "os.posix_spawnp", "os.exec", "os.spawn", "os.spawnv",
             "os.spawnve", "os.spawnvp", "os.spawnvpe"}


def execution_guard(event, arguments):
    if event in FORBIDDEN:
        ACTUAL_EXECUTION_EVENTS.append(event)
        raise AssertionError(("Source controls forbid execution", event))


sys.addaudithook(execution_guard)
sys.path.insert(0, str(ROOT / "tests"))
import linux_time64_native_static as static
sys.path.insert(0, str(ROOT / "tools"))
import hia_ordinary_elf as ordinary_elf


SCALARS_PREVIOUS_NATIVE_GIT = "e9b93837507a9148ea997d0650f381d3b3e91ab9"
SCALARS_SOURCE_COMMIT = "d5a603a5e00e6ea2c7425b076246d3bf375648bd"
SCALARS_ABI = "compatibility/native-linux-ktime-scalars-v1-abi.json"
SCALARS_AUTHOR = "tools/author_linux_ktime_scalars_v1.py"
SCALARS_ENTRY = "tools/run_linux_ktime_scalars_v1_checks.py"
SCALARS_NATIVE_EDITS = [
  [
    "    \"ktime\": \"linux_ktime_units_v1\",\n}",
    "    \"ktime\": \"linux_ktime_units_v1\",\n    \"ktime_scalars\": \"linux_ktime_scalars_v1\",\n}"
  ],
  [
    "def sha(raw):",
    "KTIME_SCALARS_AUTHOR_DATA_PINS = (\n    {\n        \"path\": \"src/linux_jiffies64_v1.hepta\",\n        \"bytes\": 1644,\n        \"sha256\": \"3977553fb28e95becfd175c667dff1737b6d04dcb4116142265f2b2f81e11617\",\n        \"git_blob\": \"45f81a6886c901ea9670fdbd97473873f5a56794\",\n        \"mode\": 420\n    },\n    {\n        \"path\": \"tests/fixtures/linux_ktime_units_v1/generate_hia_selfhost.py.txt\",\n        \"bytes\": 86483,\n        \"sha256\": \"3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0\",\n        \"git_blob\": \"5a509c2592420c6fcb869be2dc41da2e1630a419\",\n        \"mode\": 420\n    },\n    {\n        \"path\": \"tests/fixtures/linux_ktime_units_v1/hia_selfhost_signed.py.txt\",\n        \"bytes\": 3642,\n        \"sha256\": \"eb3140aed200e975f613b68b9e4d386dd3a8343596439dfa747646e93c40b555\",\n        \"git_blob\": \"d831a704c6e21eb9d2bcf145d18a229c53916b5d\",\n        \"mode\": 420\n    },\n)\n\n\ndef sha(raw):"
  ],
  [
    "def source_paths(subject):",
    "def ktime_scalars_author_data_paths(subject):\n    \"\"\"Read the separate scalar leaf's three pinned author data files without importing their content.\"\"\"\n    if subject[\"name\"] != \"ktime_scalars\":\n        return set()\n    paths = set()\n    for pin in KTIME_SCALARS_AUTHOR_DATA_PINS:\n        relative = Path(pin[\"path\"])\n        assert not relative.is_absolute() and \"..\" not in relative.parts\n        path = ROOT / relative\n        assert path.resolve() == path and path.is_file() and not path.is_symlink()\n        raw = path.read_bytes()\n        assert len(raw) == pin[\"bytes\"] and sha(raw) == pin[\"sha256\"]\n        assert static_admission.git_blob(raw) == pin[\"git_blob\"]\n        assert stat.S_IMODE(path.stat().st_mode) == pin[\"mode\"]\n        paths.add(path)\n    assert len(paths) == len(KTIME_SCALARS_AUTHOR_DATA_PINS) == 3\n    return paths\n\n\ndef source_paths(subject):"
  ],
  [
    "    paths.update(ktime_author_data_paths(subject))",
    "    paths.update(ktime_author_data_paths(subject))\n    paths.update(ktime_scalars_author_data_paths(subject))"
  ]
]
SCALARS_SOURCE_PINS = {
  "compatibility/hia-link-disjoint-toolchain-lock.json": {
    "bytes": 4436,
    "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04",
    "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f",
    "mode": 420
  },
  "compatibility/native-linux-ktime-scalars-v1-abi.json": {
    "bytes": 4997,
    "sha256": "4a874fa46e3f023c9b696edae9743bb98bbf6c573902057d65cb4936e52c6ead",
    "git_blob": "db53b63968888966b05b504a4b0081ac9ae5b19f",
    "mode": 420
  },
  "compatibility/native-linux-ktime-scalars-v1-linux-source-lock.json": {
    "bytes": 8522,
    "sha256": "410c506aa036b134783ba1d8affd847ec345f89569dfa164c29391c227e92c44",
    "git_blob": "02b82bee527d9b06529cd92e5006e4a70d8db243",
    "mode": 420
  },
  "docs/native-linux-ktime-scalars-v1.md": {
    "bytes": 5629,
    "sha256": "32e62de8d0911b455eb1ded37ac34a5fdbd0063d8cd8c8a2b655df06a3c5837f",
    "git_blob": "d2a2c64271e44f856a86964703dacc4ca72a742d",
    "mode": 420
  },
  "src/linux_jiffies64_v1.hepta": {
    "bytes": 1644,
    "sha256": "3977553fb28e95becfd175c667dff1737b6d04dcb4116142265f2b2f81e11617",
    "git_blob": "45f81a6886c901ea9670fdbd97473873f5a56794",
    "mode": 420
  },
  "src/linux_ktime_scalars_v1.hepta": {
    "bytes": 2164,
    "sha256": "575fa928aedcb307fe86925616880757de759aad5b28561bcd8addaa62fe8e21",
    "git_blob": "e7725df0953c87efdb0219b11d1d778c532d70e6",
    "mode": 420
  },
  "tests/fixtures/linux_ktime_units_v1/generate_hia_selfhost.py.txt": {
    "bytes": 86483,
    "sha256": "3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0",
    "git_blob": "5a509c2592420c6fcb869be2dc41da2e1630a419",
    "mode": 420
  },
  "tests/fixtures/linux_ktime_units_v1/hia_selfhost_signed.py.txt": {
    "bytes": 3642,
    "sha256": "eb3140aed200e975f613b68b9e4d386dd3a8343596439dfa747646e93c40b555",
    "git_blob": "d831a704c6e21eb9d2bcf145d18a229c53916b5d",
    "mode": 420
  },
  "tests/linux_ktime_scalars_v1_cases.py": {
    "bytes": 2290,
    "sha256": "1b9df34ad9480b120c227789e79a18251b3f32dace4e4406929ad02c753b8f91",
    "git_blob": "e6343b6fb16cda75a67da79ded394852daa1b84b",
    "mode": 420
  },
  "tests/linux_ktime_scalars_v1_reference.py": {
    "bytes": 1775,
    "sha256": "8386900976d0db1ec72ca5d74eb3f2300f1ed75b5dd73d88069548f5e8048b39",
    "git_blob": "d055904cae5abe2ad0c3c1d1876dc526338742e4",
    "mode": 420
  },
  "tests/linux_ktime_scalars_v1_text.py": {
    "bytes": 5239,
    "sha256": "5a7ebf741a7948dd62191a3097d1780ee8147054b1708353857c7f8b15e299a9",
    "git_blob": "c73c4e69047c6f31a9f0c27fc45bc0bb150a26e2",
    "mode": 420
  },
  "tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h": {
    "bytes": 321,
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43",
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "mode": 420
  },
  "tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h": {
    "bytes": 1466,
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b",
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0",
    "mode": 420
  },
  "tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h": {
    "bytes": 863,
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a",
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
    "mode": 420
  },
  "tests/linux_reference/ktime_units_locked/include/linux/ktime.h": {
    "bytes": 5542,
    "sha256": "760577ab19ee8552aeb822ae1a1114b0caa3b5e6e821063eb52b1fc4f2d6816a",
    "git_blob": "f247e564602fcc0614d8f1cf08e340dfa280c381",
    "mode": 420
  },
  "tests/linux_reference/ktime_units_locked/include/linux/types.h": {
    "bytes": 7039,
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6",
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420
  },
  "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h": {
    "bytes": 1107,
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6",
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
    "mode": 420
  },
  "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h": {
    "bytes": 879,
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc",
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420
  },
  "tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h": {
    "bytes": 2035,
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd",
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420
  },
  "tests/linux_reference/ktime_units_locked/include/vdso/time64.h": {
    "bytes": 426,
    "sha256": "7bea2fb74771207f25d0d7659867388c65b74479e0aa7903c4ad0c7e8fac5834",
    "git_blob": "b40cfa2aa33c8dea1aa431cdf7af97ab45b7f9fb",
    "mode": 420
  },
  "tests/test_linux_ktime_scalars_v1.py": {
    "bytes": 13084,
    "sha256": "0fe00bab71ece81771f23d3719daf85aada9db52e4ad71f5c150355a514ad21a",
    "git_blob": "49d9f205fa5e795acd573e2f4672b52e22ae5bb0",
    "mode": 420
  },
  "tools/author_linux_ktime_scalars_v1.py": {
    "bytes": 17035,
    "sha256": "2c538056ac99820649dd4473632556e10d9560856a152988512871a015f93da3",
    "git_blob": "9fcb3eb19f62f503ccc8e1786b38af88001a8d5e",
    "mode": 420
  }
}
SCALARS_ENTRY_PINS = {
  "tools/run_linux_ktime_scalars_v1_checks.py": {
    "bytes": 23334,
    "sha256": "1cf5a3a5ee8e96dca26c2dfc7576c7165957b7222453720bf572ecdb76187781",
    "git_blob": "5909e51c018a1f309c1bc9360fe1a348aeb1cf88",
    "mode": 420
  },
  "tools/linux_time64_native.mk": {
    "bytes": 13734,
    "git_blob": "35f18772c2283ff8fdc3bbeadc685c20d66cd659",
    "mode": 420,
    "sha256": "bf808c4c68cca9e892622004eae98fe4f84c3942e5c0aaa2e9f5d85f6df1e93b"
  },
  ".github/workflows/native-linux-time64-values-v1.yml": {
    "bytes": 15175,
    "git_blob": "21d7f50e885fbe9ce042a6f3db03633f5e2561b3",
    "mode": 420,
    "sha256": "778961b01e7baf3b2e418da95cba60f66646167846b1b92d1fc3950475a253c9"
  }
}
SCALARS_MAKE_EDITS = [
  [
    ".PHONY: test-linux-time64-jiffies-source test-linux-time64-ktime-source",
    ".PHONY: test-linux-time64-jiffies-source test-linux-time64-ktime-source test-linux-time64-ktime_scalars-source"
  ],
  [
    "build-linux-time64-native:\n",
    "test-linux-time64-ktime_scalars-source:\n\t$(call time64_alias_logged,ktime-scalars-source,tools/run_linux_ktime_scalars_v1_checks.py --root \"$(CURDIR)\" --output \"$(TIME64_NATIVE_WORK)/ktime-scalars-source\")\n\nbuild-linux-time64-native:\n"
  ]
]
SCALARS_WORKFLOW_EDITS = [
  [
    "component: [values, arithmetic, timeval, calendar, predicates, jiffies, ktime]",
    "component: [values, arithmetic, timeval, calendar, predicates, jiffies, ktime, ktime_scalars]"
  ]
]

R7_NATIVE_GIT = "73ba8b6c946b81b875fcbe772a51211cfceb928c"
R7_STATIC_HELPER_GIT = "f35fbd365b74aee64bee537506972db2cf6636d0"
PUBLISHED_KTIME_NATIVE_GIT = "42561b6e418e0ad95ea0a03f3e5bb4475226bdbd"
PUBLISHED_KTIME_COMMIT = "a87143c14671eb6d4c2e6ce4517522f0ece40f67"
KTIME_ABI = "compatibility/native-linux-ktime-units-v1-abi.json"
KTIME_AUTHOR = "tools/author_linux_ktime_units_v1.py"
KTIME_ADAPTER = "tests/linux_ktime_units_native_cases.py"
KTIME_PUBLIC_REGISTRY_EDITS = [
  [
    "    \"jiffies\": \"linux_jiffies64_v1\",\n}",
    "    \"jiffies\": \"linux_jiffies64_v1\",\n    \"ktime\": \"linux_ktime_units_v1\",\n}"
  ],
  [
    "    \"jiffies\": (\"linux_jiffies64_native_cases\", \"linux_jiffies64_native_cases\"),\n}",
    "    \"jiffies\": (\"linux_jiffies64_native_cases\", \"linux_jiffies64_native_cases\"),\n    \"ktime\": (\"linux_ktime_units_native_cases\", \"linux_ktime_units_native_cases\"),\n}"
  ]
]
KTIME_DATA_EDITS = [
  [
    "def sha(raw):",
    "KTIME_AUTHOR_DATA_PINS = (\n    {\n        \"path\": \"src/linux_calendar64_values_v1.hepta\",\n        \"bytes\": 9133,\n        \"sha256\": \"c3608b5030f3a35a0fb9827b4bb336084826373aa51ab9141a0919a07f134d81\",\n        \"git_blob\": \"a898ee81e1a565f33975da21918dce4190035048\",\n        \"mode\": 420\n    },\n    {\n        \"path\": \"tests/fixtures/linux_ktime_units_v1/generate_hia_selfhost.py.txt\",\n        \"bytes\": 86483,\n        \"sha256\": \"3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0\",\n        \"git_blob\": \"5a509c2592420c6fcb869be2dc41da2e1630a419\",\n        \"mode\": 420\n    },\n    {\n        \"path\": \"tests/fixtures/linux_ktime_units_v1/hia_selfhost_signed.py.txt\",\n        \"bytes\": 3642,\n        \"sha256\": \"eb3140aed200e975f613b68b9e4d386dd3a8343596439dfa747646e93c40b555\",\n        \"git_blob\": \"d831a704c6e21eb9d2bcf145d18a229c53916b5d\",\n        \"mode\": 420\n    },\n)\n\n\ndef sha(raw):"
  ],
  [
    "def source_paths(subject):",
    "def ktime_author_data_paths(subject):\n    \"\"\"Read the three pinned author data files without importing their content.\"\"\"\n    if subject[\"name\"] != \"ktime\":\n        return set()\n    paths = set()\n    for pin in KTIME_AUTHOR_DATA_PINS:\n        relative = Path(pin[\"path\"])\n        assert not relative.is_absolute() and \"..\" not in relative.parts\n        path = ROOT / relative\n        assert path.resolve() == path and path.is_file() and not path.is_symlink()\n        raw = path.read_bytes()\n        assert len(raw) == pin[\"bytes\"] and sha(raw) == pin[\"sha256\"]\n        assert static_admission.git_blob(raw) == pin[\"git_blob\"]\n        assert stat.S_IMODE(path.stat().st_mode) == pin[\"mode\"]\n        paths.add(path)\n    assert len(paths) == len(KTIME_AUTHOR_DATA_PINS) == 3\n    return paths\n\n\ndef source_paths(subject):"
  ],
  [
    "    paths.update(locked_linux_paths(subject))",
    "    paths.update(locked_linux_paths(subject))\n    paths.update(ktime_author_data_paths(subject))"
  ]
]
KTIME_CONTROL_PINS = {
  "compatibility/native-linux-ktime-units-v1-abi.json": {
    "bytes": 5845,
    "sha256": "98865ba52eb5dabfde8b2ec0251a0907b95cab3760ffffec03caeb8262e3c312",
    "git_blob": "cb580b9b44493a3af2bf58a7c5441c7169070ab3",
    "mode": 420
  },
  "compatibility/native-linux-ktime-units-v1-linux-source-lock.json": {
    "bytes": 5160,
    "sha256": "f488cfcd1dfeddfd1db08e54f40d065be500a2a9e6349bb9b22e32acb8fae8db",
    "git_blob": "dfb910858dd888faa4ce0dbe1718cb7beec4ffd0",
    "mode": 420
  },
  "src/linux_calendar64_values_v1.hepta": {
    "bytes": 9133,
    "sha256": "c3608b5030f3a35a0fb9827b4bb336084826373aa51ab9141a0919a07f134d81",
    "git_blob": "a898ee81e1a565f33975da21918dce4190035048",
    "mode": 420
  },
  "src/linux_ktime_units_v1.hepta": {
    "bytes": 5278,
    "sha256": "79a65870741481189201a10d1cf5eac1d43d267ff88f1868353e16831648f36d",
    "git_blob": "6596b3f8b21e83a563569c7aa0aee4a995cccbdd",
    "mode": 420
  },
  "tests/fixtures/linux_ktime_units_v1/generate_hia_selfhost.py.txt": {
    "bytes": 86483,
    "sha256": "3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0",
    "git_blob": "5a509c2592420c6fcb869be2dc41da2e1630a419",
    "mode": 420
  },
  "tests/fixtures/linux_ktime_units_v1/hia_selfhost_signed.py.txt": {
    "bytes": 3642,
    "sha256": "eb3140aed200e975f613b68b9e4d386dd3a8343596439dfa747646e93c40b555",
    "git_blob": "d831a704c6e21eb9d2bcf145d18a229c53916b5d",
    "mode": 420
  },
  "tests/linux_ktime_units_native_cases.py": {
    "bytes": 2029,
    "sha256": "68a15eb7dd92baa22a95e22a9fe6455af4a362c5c9b041670b5246f5917436cb",
    "git_blob": "3c22a92a60d511e6af936437ff36546bf5f6379d",
    "mode": 420
  },
  "tests/linux_ktime_units_v1_cases.py": {
    "bytes": 3075,
    "sha256": "0bacace691150952a170dec448b3f8cf75f7eeb6e12fca7e2b03138c920b8d59",
    "git_blob": "0029d211fb0aafdd317faef6e7d7479b73944b64",
    "mode": 420
  },
  "tests/linux_ktime_units_v1_reference.py": {
    "bytes": 1567,
    "sha256": "b81e04bf9ce6efead4ce3b476aca0473f8c14efe3c811e16ee1c79aebc7bd7ab",
    "git_blob": "f53e513993d24adfbdf99b613c08305d80bd0fd1",
    "mode": 420
  },
  "tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h": {
    "bytes": 321,
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43",
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "mode": 420
  },
  "tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h": {
    "bytes": 1466,
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b",
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0",
    "mode": 420
  },
  "tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h": {
    "bytes": 863,
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a",
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
    "mode": 420
  },
  "tests/linux_reference/ktime_units_locked/include/linux/ktime.h": {
    "bytes": 5542,
    "sha256": "760577ab19ee8552aeb822ae1a1114b0caa3b5e6e821063eb52b1fc4f2d6816a",
    "git_blob": "f247e564602fcc0614d8f1cf08e340dfa280c381",
    "mode": 420
  },
  "tests/linux_reference/ktime_units_locked/include/linux/types.h": {
    "bytes": 7039,
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6",
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420
  },
  "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h": {
    "bytes": 1107,
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6",
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
    "mode": 420
  },
  "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h": {
    "bytes": 879,
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc",
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420
  },
  "tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h": {
    "bytes": 2035,
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd",
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420
  },
  "tests/linux_reference/ktime_units_locked/include/vdso/time64.h": {
    "bytes": 426,
    "sha256": "7bea2fb74771207f25d0d7659867388c65b74479e0aa7903c4ad0c7e8fac5834",
    "git_blob": "b40cfa2aa33c8dea1aa431cdf7af97ab45b7f9fb",
    "mode": 420
  },
  "tools/author_linux_ktime_units_v1.py": {
    "bytes": 18478,
    "sha256": "705f22fbd5217aed1fc38060938948a6c178f0a740e56313f870170c5348c9e0",
    "git_blob": "999994143e1e89f0f94a4534d47c7704e35c3c85",
    "mode": 420
  }
}
ARCHIVED_NATIVE_GIT = "73226c40d1dbe39f9d32e3a3fbb86333a96bad6c"
BASE_NATIVE_GIT = "2a4dea4188d82140bd01dcf40a24231bd5b97b55"
R6_PUBLIC_NATIVE_GIT = "3359b79df3dc46778cf7723d2b4406d9c70ff3e3"
R6_STATIC_NATIVE_GIT = "de7e4a9a3baf47d74e2c1160ca87007408cbf0b6"
R6_STATIC_HELPER_GIT = "08f9f12d5e2045666e628e1a28e7fb604d261bfc"
PREVIOUS_NATIVE_GIT = "33761934f5af6cfe0b2f854ead06100ec688adda"
PREVIOUS_STATIC_NATIVE_GIT = "6e1fc55ac9ab0edba31c540d7d4f3495c49427ae"
ORDINARY_ELF_GIT = "a9bd03c973791df6c65a256b088cc78da2126b30"
PUBLISHED_BASELINE_EDITS = [
  [
    "import check_stack_unsigned_core_arithmetic as stack",
    "import check_stack_unsigned_core_arithmetic as stack\nimport hia_ordinary_elf as ordinary_elf"
  ],
  [
    "    linked = elf(Path(library_path).read_bytes())",
    "    linked = elf(Path(library_path).read_bytes())\n    ordinary_elf.validate(Path(library_path).read_bytes(), linked, list(exports))"
  ],
  [
    "KINDS = {1: \"u64\", 6: \"readbuf\", 7: \"mutbuf\"}",
    "KINDS = {1: \"u64\", 6: \"readbuf\", 7: \"mutbuf\"}\nCOMPONENTS = {\n    \"values\": \"linux_time64_values_v1\",\n    \"arithmetic\": \"linux_time64_arithmetic_v1\",\n    \"timeval\": \"linux_timeval64_values_v1\",\n}"
  ],
  [
    "    assert name in (\"values\", \"arithmetic\")\n    stem = \"linux_time64_\" + name + \"_v1\"",
    "    assert name in COMPONENTS\n    stem = COMPONENTS[name]"
  ],
  [
    "    abi = ROOT / \"compatibility\" / (\"native-linux-time64-\" + name + \"-v1-abi.json\")",
    "    abi = ROOT / \"compatibility\" / (\"native-\" + stem.replace(\"_\", \"-\") + \"-abi.json\")"
  ],
  [
    "    paths.add(ROOT / \"compatibility\" / (\"native-linux-time64-\" + subject[\"name\"] + \"-v1-linux-source-lock.json\"))",
    "    paths.add(subject[\"abi\"].with_name(subject[\"abi\"].name.replace(\"-abi.json\", \"-linux-source-lock.json\")))"
  ],
  [
    "    build_parser.add_argument(\"--component\", choices=(\"values\", \"arithmetic\"), default=\"values\")",
    "    build_parser.add_argument(\"--component\", choices=tuple(COMPONENTS), default=\"values\")"
  ]
]
SCALAR_CAMPAIGN_EDITS = [
  [
    "    \"timeval\": \"linux_timeval64_values_v1\",\n}",
    "    \"timeval\": \"linux_timeval64_values_v1\",\n    \"calendar\": \"linux_calendar64_values_v1\",\n    \"predicates\": \"linux_time64_predicates_v1\",\n}"
  ],
  [
    "class GuardedRoot:",
    "def campaign_alignments(subject):\n    return ALIGNMENTS if any(code in (6, 7) for row in subject[\"exports\"]\n                             for code in row[\"parameter_codes\"]) else (0,)\n\n\nclass GuardedRoot:"
  ],
  [
    "    rows = validate_cases(subject)\n    report = {\"schema\": HOST_SCHEMA",
    "    rows = validate_cases(subject)\n    alignments = campaign_alignments(subject)\n    report = {\"schema\": HOST_SCHEMA"
  ],
  [
    "\"full_linux_acceptance\": \"HOLD\", \"alignments\": list(ALIGNMENTS)}",
    "\"full_linux_acceptance\": \"HOLD\", \"alignments\": list(alignments)}"
  ],
  [
    "                for alignment in ALIGNMENTS:",
    "                for alignment in alignments:"
  ],
  [
    "        rows = validate_cases(subject)\n        observations =",
    "        rows = validate_cases(subject)\n        alignments = campaign_alignments(subject)\n        observations ="
  ],
  [
    "        assert report[\"alignments\"] == list(ALIGNMENTS)\n        assert len(observations) == report[\"completed_calls\"] == len(rows) * len(ALIGNMENTS)",
    "        assert report[\"alignments\"] == list(alignments)\n        assert len(observations) == report[\"completed_calls\"] == len(rows) * len(alignments)"
  ],
  [
    "        for index, (alignment, case) in enumerate((alignment, case) for alignment in ALIGNMENTS for case in rows):",
    "        for index, (alignment, case) in enumerate((alignment, case) for alignment in alignments for case in rows):"
  ]
]
JIFFIES_PUBLIC_EDITS = [
  [
    "GUARD = 32\nALIGNMENTS = (0, 1)\nKINDS = {1: \"u64\", 6: \"readbuf\", 7: \"mutbuf\"}\nCOMPONENTS = {\n    \"values\": \"linux_time64_values_v1\",\n    \"arithmetic\": \"linux_time64_arithmetic_v1\",\n    \"timeval\": \"linux_timeval64_values_v1\",\n    \"calendar\": \"linux_calendar64_values_v1\",\n    \"predicates\": \"linux_time64_predicates_v1\",\n}\n\n",
    "GUARD = 32\nALIGNMENTS = (0, 1)\nKINDS = {1: \"u64\", 6: \"readbuf\", 7: \"mutbuf\"}\nRESULT_KINDS = {1: \"u64\", 5: \"bool\"}\nCOMPONENTS = {\n    \"values\": \"linux_time64_values_v1\",\n    \"arithmetic\": \"linux_time64_arithmetic_v1\",\n    \"timeval\": \"linux_timeval64_values_v1\",\n    \"calendar\": \"linux_calendar64_values_v1\",\n    \"predicates\": \"linux_time64_predicates_v1\",\n    \"jiffies\": \"linux_jiffies64_v1\",\n}\nCORPUS_MODULES = {\n    \"jiffies\": (\"linux_jiffies64_native_cases\", \"linux_jiffies64_native_cases\"),\n}\n\n"
  ],
  [
    "        (\"exports(\" + \",\".join(names) + \")\").encode()]\n    for row in exports:\n        kinds = [KINDS[code] for code in row[\"parameter_codes\"]]\n        assert row[\"result_code\"] == row[\"metadata_contract\"] == 1\n        assert row[\"scalar_register_words\"] == sum(2 if kind.endswith(\"buf\") else 1 for kind in kinds)\n        assert row[\"scalar_register_words\"] <= 6\n        signature = re.search(rb\"^fn \" + row[\"name\"].encode() + rb\"\\(([^()]*)\\) -> \\(u64\\)\", raw, re.M)\n        assert signature\n        assert [item.split(\":\")[1] for item in signature.group(1).decode().split(\",\")] == kinds\n    cases = importlib.import_module(stem + \"_cases\")\n    reference = importlib.import_module(stem + \"_reference\")\n    assert tuple(reference.EXPORTS) == tuple(names)\n    return {\"name\": name, \"stem\": stem, \"source\": source, \"abi\": abi,\n            \"contract\": contract, \"exports\": exports, \"cases\": cases,\n            \"reference\": reference}\n\n\ndef source_paths(subject):\n    paths = {Path(__file__).resolve(), subject[\"source\"], subject[\"abi\"],\n             Path(subject[\"cases\"].__file__), Path(subject[\"reference\"].__file__)}",
    "        (\"exports(\" + \",\".join(names) + \")\").encode()]\n    for row in exports:\n        kinds = [KINDS[code] for code in row[\"parameter_codes\"]]\n        assert type(row[\"result_code\"]) is int\n        result_kind = RESULT_KINDS[row[\"result_code\"]]\n        assert row[\"result\"] == result_kind\n        assert type(row[\"metadata_contract\"]) is int and row[\"metadata_contract\"] == 1\n        if result_kind == \"bool\":\n            canonical = row[\"canonical_result_values\"]\n            assert type(canonical) is list and canonical == [0, 1]\n            assert all(type(value) is int for value in canonical)\n        assert row[\"scalar_register_words\"] == sum(2 if kind.endswith(\"buf\") else 1 for kind in kinds)\n        assert row[\"scalar_register_words\"] <= 6\n        signature = re.search(rb\"^fn \" + row[\"name\"].encode() + rb\"\\(([^()]*)\\) -> \\((u64|bool)\\)\", raw, re.M)\n        assert signature\n        assert signature.group(2).decode() == result_kind\n        assert [item.split(\":\")[1] for item in signature.group(1).decode().split(\",\")] == kinds\n    cases_module, reference_module = CORPUS_MODULES.get(name, (stem + \"_cases\", stem + \"_reference\"))\n    cases = importlib.import_module(cases_module)\n    reference = importlib.import_module(reference_module)\n    assert tuple(reference.EXPORTS) == tuple(names)\n    return {\"name\": name, \"stem\": stem, \"source\": source, \"abi\": abi,\n            \"contract\": contract, \"exports\": exports, \"cases\": cases,\n            \"reference\": reference}\n\n\ndef locked_linux_paths(subject):\n    lock_path = subject[\"abi\"].with_name(subject[\"abi\"].name.replace(\"-abi.json\", \"-linux-source-lock.json\"))\n    lock = json.loads(lock_path.read_bytes())\n    assert lock[\"commit\"] == subject[\"contract\"][\"linux_reference\"][\"commit\"]\n    assert lock_path.relative_to(ROOT).as_posix() == subject[\"contract\"][\"linux_reference\"][\"lock\"]\n    files = lock[\"files\"]\n    assert type(files) in (dict, list) and files\n    entries = list(files.items()) if type(files) is dict else [(row[\"local_path\"], row) for row in files]\n    assert len({name for name, _ in entries}) == len(entries)\n    paths = {lock_path}\n    for name, row in entries:\n        relative = Path(name)\n        assert not relative.is_absolute() and \"..\" not in relative.parts\n        path = ROOT / relative\n        assert path.resolve() == path and path.is_file() and not path.is_symlink()\n        raw = path.read_bytes()\n        assert type(row[\"bytes\"]) is int and len(raw) == row[\"bytes\"]\n        assert sha(raw) == row[\"sha256\"]\n        paths.add(path)\n    return paths\n\n\ndef source_paths(subject):\n    paths = {Path(__file__).resolve(), subject[\"source\"], subject[\"abi\"],\n             Path(subject[\"cases\"].__file__), Path(subject[\"reference\"].__file__)}"
  ],
  [
    "    paths.update(stack.source_paths())\n    paths.update(ROOT.glob(\"tests/linux_reference/time64_locked/**/*.h\"))\n    paths.update(ROOT.glob(\"tests/linux_reference/time64_locked/**/*.c\"))\n    paths.add(subject[\"abi\"].with_name(subject[\"abi\"].name.replace(\"-abi.json\", \"-linux-source-lock.json\")))\n    paths.add(ROOT / \"src/linux_dirent64_batch.hepta\")\n    paths.add(ROOT / \"tools\" / (\"author_\" + subject[\"stem\"] + \".py\"))\n    pending = list(paths)",
    "    paths.update(stack.source_paths())\n    paths.update(ROOT.glob(\"tests/linux_reference/time64_locked/**/*.h\"))\n    paths.update(ROOT.glob(\"tests/linux_reference/time64_locked/**/*.c\"))\n    paths.update(locked_linux_paths(subject))\n    paths.add(ROOT / \"src/linux_dirent64_batch.hepta\")\n    paths.add(ROOT / \"tools\" / (\"author_\" + subject[\"stem\"] + \".py\"))\n    pending = list(paths)"
  ],
  [
    "    exports = {row[\"name\"]: row for row in subject[\"exports\"]}\n    assert {row[\"entry\"] for row in rows} == set(exports), \"Every public export needs cases\"\n    for case in rows:\n        codes = exports[case[\"entry\"]][\"parameter_codes\"]\n        assert len(case[\"args\"]) == len(codes)\n        outputs = [index for index, code in enumerate(codes) if code == 7]\n        assert outputs == ([] if case[\"output_index\"] is None else [case[\"output_index\"]])",
    "    exports = {row[\"name\"]: row for row in subject[\"exports\"]}\n    assert {row[\"entry\"] for row in rows} == set(exports), \"Every public export needs cases\"\n    for case in rows:\n        export = exports[case[\"entry\"]]\n        codes = export[\"parameter_codes\"]\n        assert len(case[\"args\"]) == len(codes)\n        outputs = [index for index, code in enumerate(codes) if code == 7]\n        assert outputs == ([] if case[\"output_index\"] is None else [case[\"output_index\"]])"
  ],
  [
    "                assert type(value) is int and 0 <= value < (1 << 64)\n            else:\n                assert isinstance(value, (bytes, bytearray))\n    return rows\n\n",
    "                assert type(value) is int and 0 <= value < (1 << 64)\n            else:\n                assert isinstance(value, (bytes, bytearray))\n        if export[\"result_code\"] == 5:\n            result, _ = subject[\"cases\"].expected(case)\n            assert type(result) is int and result in (0, 1)\n    return rows\n\n"
  ]
]
HELPER_R7_EDITS = [
  [
    "COPIED_FUNCTIONS = (\"inspect_object\", \"text_bindings\", \"admit_and_link_static\")",
    "COPIED_FUNCTIONS = (\"inspect_object\", \"text_bindings\", \"admit_and_link_static\")\n\nJIFFIES_PINS = {\n    \"source\": {\n        \"path\": \"src/linux_jiffies64_v1.hepta\", \"bytes\": 1644,\n        \"sha256\": \"3977553fb28e95becfd175c667dff1737b6d04dcb4116142265f2b2f81e11617\",\n        \"git_blob\": \"45f81a6886c901ea9670fdbd97473873f5a56794\",\n    },\n    \"abi\": {\n        \"path\": \"compatibility/native-linux-jiffies64-v1-abi.json\", \"bytes\": 8537,\n        \"sha256\": \"9ac3d9eb75358a5a9ef97c400f912e1d57f0953d23a1ee7611fdb927f08efe0c\",\n        \"git_blob\": \"e74305e0da57fde8f6985e6f80996251d2d85c68\",\n    },\n}\nJIFFIES_SIGNATURES = (\n    (\"native_linux_time_after64_v1\", (1, 1)),\n    (\"native_linux_time_before64_v1\", (1, 1)),\n    (\"native_linux_time_after_eq64_v1\", (1, 1)),\n    (\"native_linux_time_before_eq64_v1\", (1, 1)),\n    (\"native_linux_time_in_range64_v1\", (1, 1, 1)),\n)\n"
  ],
  [
    "def composition(contract):",
    "def pinned_jiffies_records(contract, source_raw, abi_raw):\n    \"\"\"Admit only the exact published five-export bool source and complete ABI.\"\"\"\n    for role, raw in ((\"source\", source_raw), (\"abi\", abi_raw)):\n        pin = JIFFIES_PINS[role]\n        assert isinstance(raw, bytes)\n        assert (len(raw), sha(raw), git_blob(raw)) == (\n            pin[\"bytes\"], pin[\"sha256\"], pin[\"git_blob\"]), role\n    # Compare JSON encodings so True/False cannot stand in for pinned integers.\n    pinned = json.loads(abi_raw)\n    assert json.dumps(contract, sort_keys=True, separators=(\",\", \":\"), allow_nan=False) == (\n        json.dumps(pinned, sort_keys=True, separators=(\",\", \":\"), allow_nan=False))\n    assert contract[\"source\"] == JIFFIES_PINS[\"source\"][\"path\"]\n    assert contract[\"profile\"] == \"hepta.hia.program.disjoint.v1\"\n    assert contract[\"imports\"] == [] and contract[\"import_count\"] == 0\n    assert type(contract[\"export_count\"]) is int and contract[\"export_count\"] == 5\n    expected = [[name, 2, list(parameters), 5, 0, len(parameters), 0, 1]\n                for name, parameters in JIFFIES_SIGNATURES]\n    records = expected_records(contract)\n    assert records == expected\n    for row in contract[\"exports\"]:\n        assert row[\"result\"] == \"bool\" and row[\"canonical_result_values\"] == [0, 1]\n        assert row[\"effects\"] == []\n        assert all(type(value) is int for value in row[\"canonical_result_values\"])\n    return records\n\n\ndef checked_jiffies_records(contract):\n    roots = {}\n    for role, pin in JIFFIES_PINS.items():\n        path = ROOT / pin[\"path\"]\n        assert path.resolve() == path and path.is_file() and not path.is_symlink()\n        roots[role] = path.read_bytes()\n    return pinned_jiffies_records(contract, roots[\"source\"], roots[\"abi\"])\n\n\ndef composition(contract):"
  ],
  [
    "    assert contract[\"export_count\"] == len(names)\n    for record in records:",
    "    assert contract[\"export_count\"] == len(names)\n    jiffies = any(record[3] == 5 for record in records)\n    if jiffies:\n        assert records == checked_jiffies_records(contract)\n    for record in records:"
  ],
  [
    "        assert kind == 2 and result == agreement == 1 and calls == 0",
    "        if jiffies:\n            assert kind == 2 and result == 5 and agreement == 1 and calls == 0 and effects == 0\n            assert parameters in ([1, 1], [1, 1, 1])\n        else:\n            assert kind == 2 and result == agreement == 1 and calls == 0"
  ]
]

ARCHIVE = ROOT / "validation/linux-time64-native-20261223/strict-replay-evidence.tar.xz"
ARCHIVE_SHA = "dd59b1a9a396e5d9eb155237685b49ea88cca9775290ee363f53811621c5cba9"
BASE_MEMBER = "time64-values-build-r3/inputs/tests/linux_time64_native.py"
RETAINED = ("verify_compiler_commands", "verify_compilers", "validate_cases",
            "guard", "GuardedRoot", "validate_observation", "loaded_exports",
            "append_json", "encoded_arguments", "run_host", "no_execution",
            "verify_host", "main", "text_binding", "campaign_alignments",
            "component", "locked_linux_paths")
CONTROL_PINS = {
    "tests/test_linux_time64_native.py": "fd426af4f846791331b36d0ab3d94f1f784af228",
    "tests/test_linux_time64_native_replay_controls.py": "11bebae338d445e979def39187fc70c9fb05ebe2",
}
OUTPUT = None
COMPONENT_ABIS = {
    "values": "compatibility/native-linux-time64-values-v1-abi.json",
    "arithmetic": "compatibility/native-linux-time64-arithmetic-v1-abi.json",
    "timeval": "compatibility/native-linux-timeval64-values-v1-abi.json",
    "calendar": "compatibility/native-linux-calendar64-values-v1-abi.json",
    "predicates": "compatibility/native-linux-time64-predicates-v1-abi.json",
    "jiffies": "compatibility/native-linux-jiffies64-v1-abi.json",
}
EXTERNAL_TIMEVAL_ABI_GIT = "74c1b15ad53f4f1a5658ea9c8ca1dee7059641d6"
EXTERNAL_COMPONENT_ABI_PINS = {
    "calendar": "4d351ea9c74529300859f11dcf11f3655b774962",
    "predicates": "09723bedac8be13eb27fd37d0c98cda38fa54e25",
    "jiffies": "e74305e0da57fde8f6985e6f80996251d2d85c68",
}
FAILED_LINK_FIXTURES = {
  "values": {
    "path": "tests/fixtures/linux_time64_static_linker_r1_values.elf",
    "bytes": 27416,
    "sha256": "49f082b1cf8ee81cb57a0fa67ee5240431c11f2f70cb1e8d16d1d23a24077e8b",
    "original_job": "1a2a1d825b8-d253-1122f",
    "hash_offset": 456,
    "hash_bytes": 44
  },
  "arithmetic": {
    "path": "tests/fixtures/linux_time64_static_linker_r1_arithmetic.elf",
    "bytes": 22568,
    "sha256": "3006884d06b77d81ae58b4e4fe37b95045b88e1d7692f3256ce6bede654457b3",
    "original_job": "1a2a1d8415b-d253-11235",
    "hash_offset": 456,
    "hash_bytes": 36
  }
}

NATIVE_EDITS = [
  [
    "from hia_object_snapshot import sealed_objects, verify_originals",
    "from hia_object_snapshot import sealed_objects, verify_originals\nimport linux_time64_native_static as static_admission"
  ],
  [
    "BUILD_SCHEMA = \"heptakernel.linux-time64-native-build.v1\"",
    "LEGACY_BUILD_SCHEMA = \"heptakernel.linux-time64-native-build.v1\"\nBUILD_SCHEMA = \"heptakernel.linux-time64-native-build.v2\""
  ],
  [
    "HOST_SCHEMA = \"heptakernel.linux-time64-native-host.v1\"",
    "HOST_SCHEMA = \"heptakernel.linux-time64-native-host.v2\""
  ],
  [
    "    return sorted(visited)\n\n\ndef snapshot_sources",
    "    # The pinned static parent is source data, not an imported Python module.\n    return sorted(visited | set(static_admission.provenance_paths()))\n\n\ndef snapshot_sources"
  ],
  [
    "        report[\"source_inputs\"] = snapshot_sources(output, subject)",
    "        report[\"static_source_binding\"] = static_admission.source_binding()\n        report[\"source_inputs\"] = snapshot_sources(output, subject)"
  ],
  [
    "        inspect_object(object_path, subject)\n        report[\"object\"] = identity(object_path)",
    "        parsed_object, _ = inspect_object(object_path, subject)\n        report[\"object\"] = identity(object_path)\n        report[\"static_object\"] = {\n            \"path\": str(object_path), \"object_sha256\": sha(compiled[0]),\n            \"text_bytes\": parsed_object[\"sections\"][\".text\"][\"size\"],\n            \"text_sha256\": sha(parsed_object[\"sections\"][\".text\"][\"data\"]),\n            \"abi\": abi_records(object_path), \"source_sha256\": sha(raw)}"
  ],
  [
    "        graph = linking.admit_and_link(core_compiler, admission, [object_path],\n            exported=subject[\"exports\"][0][\"name\"], expected_object_sha256=[sha(compiled[0])])",
    "        boundary = static_admission.StaticLoadBoundary(admission)\n        report[\"static_load_observation\"] = boundary.state\n        with boundary:\n            graph = static_admission.admit_and_link_static(\n                core_compiler, admission, [report[\"static_object\"]],\n                contract=subject[\"contract\"], source=subject[\"source\"])"
  ],
  [
    "                      export_count=len(subject[\"exports\"]), artifact_files=artifacts(output))",
    "                      export_count=len(subject[\"exports\"]), artifact_files=artifacts(output),\n                      subject_library_loads=0,\n                      subject_library_load_attempts=report[\"static_load_observation\"][\"subject_load_attempts\"])"
  ],
  [
    "    subject = component(report[\"component\"])\n    output = Path(report[\"output\"])",
    "    subject = component(report[\"component\"])\n    assert report[\"static_source_binding\"] == static_admission.source_binding()\n    output = Path(report[\"output\"])"
  ],
  [
    "    assert linked[\"complete_loaded_text_unchanged\"] is True and linked[\"ctypes_result_bits\"] == 64\n    assert linked[\"native_observations\"] == linked[\"undefined_symbols\"] == []\n    assert linked[\"bindings\"] == [{\"linked_text_sha256\": text_hash, \"object_sha256\": sha(raw),\n        \"only_declared_rel32_changed\": True, \"original_text_sha256\": text_hash, \"relocations\": []}]",
    "    if report[\"schema\"] == LEGACY_BUILD_SCHEMA:\n        # Retained v1 admission fixtures remain readable as historical data.\n        # verify_build() accepts only v2 before any future host subject load.\n        assert linked[\"complete_loaded_text_unchanged\"] is True and linked[\"ctypes_result_bits\"] == 64\n        assert linked[\"native_observations\"] == linked[\"undefined_symbols\"] == []\n        assert linked[\"bindings\"] == [{\"linked_text_sha256\": text_hash, \"object_sha256\": sha(raw),\n            \"only_declared_rel32_changed\": True, \"original_text_sha256\": text_hash, \"relocations\": []}]\n    else:\n        assert report[\"schema\"] == BUILD_SCHEMA\n        parsed_object, _ = inspect_object(report[\"object\"][\"path\"], subject)\n        assert report[\"static_object\"] == {\n            \"path\": report[\"object\"][\"path\"], \"object_sha256\": sha(raw),\n            \"text_bytes\": parsed_object[\"sections\"][\".text\"][\"size\"],\n            \"text_sha256\": sha(parsed_object[\"sections\"][\".text\"][\"data\"]),\n            \"abi\": abi_records(Path(report[\"object\"][\"path\"])),\n            \"source_sha256\": sha(subject[\"source\"].read_bytes())}\n        static_admission.verify_static_link(\n            output, [report[\"static_object\"]], subject[\"contract\"],\n            subject[\"source\"], graph, report[\"static_load_observation\"],\n            core_identity=report[\"compilers\"][\"core\"])\n        assert report[\"subject_library_loads\"] == report[\"subject_library_load_attempts\"] == 0"
  ]
]




ORDER_PREVIOUS_NATIVE_GIT = "31c4ea356b94cd689dd6b0deacf9c987c5518116"
ORDER_PREVIOUS_STATIC_GIT = "f35fbd365b74aee64bee537506972db2cf6636d0"
ORDER_ABI = "compatibility/native-linux-ktime-order-v1-abi.json"
ORDER_CONTROL_PARENT = {
  "path": "tests/fixtures/linux_ktime_order_native_integration/test_linux_time64_native_static.r9.py.txt",
  "bytes": 105410,
  "sha256": "3ade6e52a5f0377fba47f5f0f462c861db51436bac63f5f5f0ab0086348b747d",
  "git_blob": "964e54b013a62873b59494c80105cd51b6e9dfcc",
  "mode": 420
}
ORDER_SOURCE_PINS = {
  "compatibility/hia-link-disjoint-toolchain-lock.json": {
    "bytes": 4436,
    "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04",
    "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f",
    "mode": 420
  },
  "compatibility/native-linux-jiffies64-v1-abi.json": {
    "bytes": 8537,
    "sha256": "9ac3d9eb75358a5a9ef97c400f912e1d57f0953d23a1ee7611fdb927f08efe0c",
    "git_blob": "e74305e0da57fde8f6985e6f80996251d2d85c68",
    "mode": 420
  },
  "compatibility/native-linux-ktime-order-v1-abi.json": {
    "bytes": 5078,
    "sha256": "3be4b1315f3acdcd9bb9d19f2fff206c11e576c1dc1d7ce5cce03dc9d36186e8",
    "git_blob": "327b01bd195d4e446e854519caeed5394ee3a0f4",
    "mode": 420
  },
  "compatibility/native-linux-ktime-order-v1-linux-source-lock.json": {
    "bytes": 4592,
    "sha256": "8c1bf201044020303973b890cff38c7f49ffc225c4152da9a6c9a4ee0f8ef1d1",
    "git_blob": "d458c19067be5885d77e7ead58beae2fdc7f4793",
    "mode": 420
  },
  "docs/native-linux-ktime-order-static-contract.md": {
    "bytes": 5391,
    "sha256": "e47cf1d5dce7d14015f0bf21686f59e148a9d5b1c539a4b41d78510e74dfd17e",
    "git_blob": "fe04111de0ad9d699efe2a9532c710a776339e3b",
    "mode": 420
  },
  "docs/native-linux-ktime-order-v1-adapter.md": {
    "bytes": 3436,
    "sha256": "02d840cffeb4fea4c0c32da3eac0901536dd642e0277dbe5d8219ef8e0b26277",
    "git_blob": "71e2375544622f7b6d01056f6eca963ccd2dcddb",
    "mode": 420
  },
  "docs/native-linux-ktime-order-v1.md": {
    "bytes": 7119,
    "sha256": "0e2c861b8007c0a7d942eb07166673cfa72c974ee256716809fb4d56d573c536",
    "git_blob": "dc5923f9112cf11d1db98c829ea50e52bca86bb2",
    "mode": 420
  },
  "src/linux_ktime_order_v1.hepta": {
    "bytes": 1589,
    "sha256": "dd79981d3932688d9b459a699bbdd5470b4e36e4c980f0a947d972c5a113e5ce",
    "git_blob": "75c9d406932ce08f9b860eca087eb98d181d1707",
    "mode": 420
  },
  "src/linux_time64_values_v1.hepta": {
    "bytes": 19589,
    "sha256": "5c774fd235bb253655835e7237235f3e8dc3f885b59708d52edfcb4fd84982f1",
    "git_blob": "e47232fcc904c97aa5c8feffaf68f7e855a2cfc0",
    "mode": 420
  },
  "tests/linux_ktime_order_native_cases.py": {
    "bytes": 2806,
    "sha256": "3c10922c96be12f4c27edfd1456bfec816e72e1d929ddc3bb3d11c73bf678f56",
    "git_blob": "ec9392b16198d449728a542f83394af7095eb19d",
    "mode": 420
  },
  "tests/linux_ktime_order_static_contract.py": {
    "bytes": 5493,
    "sha256": "4a1337f4aa07e6eadecabea2d5d5d3f84142244e3773cfa81b8de0a29aed0d90",
    "git_blob": "9f008c446adc2bb7ecc1ac370bc46052c15e32a4",
    "mode": 420
  },
  "tests/linux_ktime_order_v1_cases.py": {
    "bytes": 3254,
    "sha256": "3f22a68985981a8606910db617af8e4bd2156f62cd72d5315ea51f1a0dc8425c",
    "git_blob": "0e111c071d65ee6df8a0d1e4b19fc0ea2ba42374",
    "mode": 420
  },
  "tests/linux_ktime_order_v1_reference.py": {
    "bytes": 1701,
    "sha256": "89a0cfbb296b85d14cd462cd147e55fbc3a2729e2081aaa1f64d95101edebf95",
    "git_blob": "cca16992976d79fc277cb335b28f927390863e7b",
    "mode": 420
  },
  "tests/linux_ktime_order_v1_text.py": {
    "bytes": 10415,
    "sha256": "7a2493c084239f2efbee2ddce5a204fa4008d2bed76b7e30310a1ea0591f8403",
    "git_blob": "b3a2966ff488aa31e6b71286f534ff658a8d62ee",
    "mode": 420
  },
  "tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h": {
    "bytes": 863,
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a",
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
    "mode": 420
  },
  "tests/linux_reference/ktime_units_locked/include/linux/ktime.h": {
    "bytes": 5542,
    "sha256": "760577ab19ee8552aeb822ae1a1114b0caa3b5e6e821063eb52b1fc4f2d6816a",
    "git_blob": "f247e564602fcc0614d8f1cf08e340dfa280c381",
    "mode": 420
  },
  "tests/linux_reference/ktime_units_locked/include/linux/types.h": {
    "bytes": 7039,
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6",
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420
  },
  "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h": {
    "bytes": 879,
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc",
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420
  },
  "tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h": {
    "bytes": 2035,
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd",
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420
  },
  "tests/test_linux_ktime_order_native_cases.py": {
    "bytes": 11454,
    "sha256": "858c84b6e65f52e00a40febc0bea30f895a6975b12eb0202be754f839ddfdc38",
    "git_blob": "8ab25bf7ff9984942cfae92c41c0da142b21e125",
    "mode": 420
  },
  "tests/test_linux_ktime_order_static_contract.py": {
    "bytes": 15835,
    "sha256": "03f9a73e5c766d5fc389e8c2a11a856a7bc22cc1b88493717fb3f31fd6167114",
    "git_blob": "7cf15b468c8ca013b972ffe359acdc106c4e3ba8",
    "mode": 420
  },
  "tests/test_linux_ktime_order_v1_models.py": {
    "bytes": 16800,
    "sha256": "4a871fe6ba01fbe26a8bd06b45a749cd90884c369f3d3fd1e192cfafa54b8828",
    "git_blob": "3a67c6fb2875b6b08a6dd8ef9ebbec339f519068",
    "mode": 420
  },
  "tools/author_linux_ktime_order_v1.py": {
    "bytes": 16489,
    "sha256": "89fa315d31c89f45d4fc424558464c38c292423afc943cc5c6c35b4ca6b3c7a4",
    "git_blob": "fb1bd8dc157ab1cdc1145e2fa9775ed735787060",
    "mode": 420
  }
}
ORDER_NATIVE_EDITS = [
  {
    "label": "ninth component",
    "offset": 1640,
    "old": "    \"ktime_scalars\": \"linux_ktime_scalars_v1\",\n",
    "new": "    \"ktime_scalars\": \"linux_ktime_scalars_v1\",\n    \"ktime_order\": \"linux_ktime_order_v1\",\n"
  },
  {
    "label": "fixed case adapter for both interfaces",
    "offset": 1832,
    "old": "    \"ktime\": (\"linux_ktime_units_native_cases\", \"linux_ktime_units_native_cases\"),\n",
    "new": "    \"ktime\": (\"linux_ktime_units_native_cases\", \"linux_ktime_units_native_cases\"),\n    \"ktime_order\": (\"linux_ktime_order_native_cases\", \"linux_ktime_order_native_cases\"),\n"
  },
  {
    "label": "three exact author data pins",
    "offset": 3752,
    "old": "def sha(raw):\n",
    "new": "KTIME_ORDER_AUTHOR_DATA_PINS = (\n    {\n        \"path\": \"compatibility/hia-link-disjoint-toolchain-lock.json\",\n        \"bytes\": 4436,\n        \"sha256\": \"c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04\",\n        \"git_blob\": \"a4b8a2a59ba99c11187cd93c8b0ca402088cd28f\",\n        \"mode\": 420\n    },\n    {\n        \"path\": \"compatibility/native-linux-jiffies64-v1-abi.json\",\n        \"bytes\": 8537,\n        \"sha256\": \"9ac3d9eb75358a5a9ef97c400f912e1d57f0953d23a1ee7611fdb927f08efe0c\",\n        \"git_blob\": \"e74305e0da57fde8f6985e6f80996251d2d85c68\",\n        \"mode\": 420\n    },\n    {\n        \"path\": \"src/linux_time64_values_v1.hepta\",\n        \"bytes\": 19589,\n        \"sha256\": \"5c774fd235bb253655835e7237235f3e8dc3f885b59708d52edfcb4fd84982f1\",\n        \"git_blob\": \"e47232fcc904c97aa5c8feffaf68f7e855a2cfc0\",\n        \"mode\": 420\n    },\n)\n\n\ndef sha(raw):\n"
  },
  {
    "label": "order-only data reader",
    "offset": 10213,
    "old": "def source_paths(subject):\n",
    "new": "def ktime_order_author_data_paths(subject):\n    \"\"\"Read the order leaf's three pinned author data files without executing them.\"\"\"\n    if subject[\"name\"] != \"ktime_order\":\n        return set()\n    paths = set()\n    for pin in KTIME_ORDER_AUTHOR_DATA_PINS:\n        relative = Path(pin[\"path\"])\n        assert not relative.is_absolute() and \"..\" not in relative.parts\n        path = ROOT / relative\n        assert path.resolve() == path and path.is_file() and not path.is_symlink()\n        raw = path.read_bytes()\n        assert len(raw) == pin[\"bytes\"] and sha(raw) == pin[\"sha256\"]\n        assert static_admission.git_blob(raw) == pin[\"git_blob\"]\n        assert stat.S_IMODE(path.stat().st_mode) == pin[\"mode\"]\n        paths.add(path)\n    assert len(paths) == len(KTIME_ORDER_AUTHOR_DATA_PINS) == 3\n    return paths\n\n\ndef source_paths(subject):\n"
  },
  {
    "label": "data closure before recursive AST walk",
    "offset": 11588,
    "old": "    paths.update(ktime_scalars_author_data_paths(subject))\n",
    "new": "    paths.update(ktime_scalars_author_data_paths(subject))\n    paths.update(ktime_order_author_data_paths(subject))\n"
  }
]
ORDER_STATIC_EDITS = [
  {
    "label": "exact-source order reader",
    "offset": 5972,
    "old": "def composition(contract):\n",
    "new": "def checked_order_records(contract):\n    \"\"\"Admit the one fixed mixed-result leaf using its complete source and ABI bytes.\"\"\"\n    from linux_ktime_order_static_contract import PINS, pinned_order_records\n    roots = {}\n    for role, pin in PINS.items():\n        path = ROOT / pin[\"path\"]\n        assert path.resolve() == path and path.is_file() and not path.is_symlink()\n        roots[role] = path.read_bytes()\n    return pinned_order_records(contract, roots[\"source\"], roots[\"abi\"])\n\n\ndef composition(contract):\n"
  },
  {
    "label": "reviewed composition branch 1",
    "offset": 6826,
    "old": "    jiffies = any(record[3] == 5 for record in records)\n    if jiffies:\n        assert records == checked_jiffies_records(contract)\n",
    "new": "    order = contract.get(\"source\") == \"src/linux_ktime_order_v1.hepta\"\n    order_records = None\n    jiffies = any(record[3] == 5 for record in records)\n    if order:\n        order_records = checked_order_records(contract)\n        assert records == order_records\n    elif jiffies:\n        assert records == checked_jiffies_records(contract)\n"
  },
  {
    "label": "reviewed composition branch 2",
    "offset": 7498,
    "old": "        if jiffies:\n            assert kind == 2 and result == 5 and agreement == 1 and calls == 0 and effects == 0\n",
    "new": "        if order:\n            assert record == order_records[names.index(name)]\n        elif jiffies:\n            assert kind == 2 and result == 5 and agreement == 1 and calls == 0 and effects == 0\n"
  }
]

def complete_block(text, name):
    matches = [node for node in ast.parse(text).body
               if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name == name]
    assert len(matches) == 1, name
    return ast.get_source_segment(text, matches[0])


def original_native():
    raw = ARCHIVE.read_bytes()
    assert len(raw) == 452532 and static.sha(raw) == ARCHIVE_SHA
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:xz") as archive:
        members = [member for member in archive.getmembers() if member.name == BASE_MEMBER]
        assert len(members) == 1 and members[0].isfile() and not members[0].issparse()
        with archive.extractfile(members[0]) as stream:
            source = stream.read()
        assert len(source) == members[0].size and static.git_blob(source) == ARCHIVED_NATIVE_GIT
    text = source.decode()
    for old, new in PUBLISHED_BASELINE_EDITS:
        assert text.count(old) == 1
        text = text.replace(old, new, 1)
    assert static.git_blob(text.encode()) == PREVIOUS_NATIVE_GIT
    for old, new in SCALAR_CAMPAIGN_EDITS:
        assert text.count(old) == 1
        text = text.replace(old, new, 1)
    assert static.git_blob(text.encode()) == R6_PUBLIC_NATIVE_GIT
    for old, new in JIFFIES_PUBLIC_EDITS:
        assert text.count(old) == 1
        text = text.replace(old, new, 1)
    source = text.encode()
    assert static.git_blob(source) == BASE_NATIVE_GIT
    return source




def elf_sections_only(raw):
    """Read ELF section headers as data; never decode or execute instructions."""
    assert isinstance(raw, bytes) and len(raw) >= 64
    assert raw[:7] == b"\x7fELF\x02\x01\x01"
    section_at = struct.unpack_from("<Q", raw, 40)[0]
    width, count, names_index = struct.unpack_from("<HHH", raw, 58)
    assert width == 64 and 0 < names_index < count <= 4096
    assert section_at + width * count <= len(raw)
    headers = [struct.unpack_from("<IIQQQQIIQQ", raw, section_at + width * index)
               for index in range(count)]
    names_header = headers[names_index]
    assert names_header[1] == 3
    names_start, names_size = names_header[4:6]
    assert names_start + names_size <= len(raw)
    names = raw[names_start:names_start + names_size]
    sections = {}
    for index, header in enumerate(headers):
        name_at, kind, flags, address, offset, size, link, info, align, stride = header
        assert 0 <= name_at < len(names)
        end = names.find(b"\0", name_at)
        assert end >= name_at
        name = names[name_at:end].decode("ascii")
        assert name not in sections and offset + size <= len(raw)
        sections[name] = {"name": name, "index": index, "type": kind,
                          "flags": flags, "address": address, "offset": offset,
                          "size": size, "link": link, "info": info,
                          "align": align, "stride": stride,
                          "data": raw[offset:offset + size]}
    assert len(sections) == count
    return {"sections": sections, "symbols": {}}


def check_gnu_link_command_contract(source):
    """Check the actual command and receipt-reader AST, without invoking either."""
    whole = complete_block(source, "admit_and_link_static")
    matches = [node for node in ast.walk(ast.parse(whole))
               if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
               and node.func.id == "command" and node.args
               and isinstance(node.args[0], ast.Constant)
               and node.args[0].value == "subject-link"]
    assert len(matches) == 1 and len(matches[0].args) == 2
    argv = matches[0].args[1]
    assert isinstance(argv, ast.List) and len(argv.elts) == 10
    assert ast.dump(argv.elts[0], include_attributes=False) == ast.dump(
        ast.parse("tools['ld']['path']", mode="eval").body, include_attributes=False)
    assert [ast.literal_eval(node) for node in argv.elts[1:8]] == [
        "-shared", "--no-undefined", "-Bsymbolic", "--hash-style=gnu",
        "-z", "noexecstack", "-o"]
    assert ast.dump(argv.elts[8], include_attributes=False) == ast.dump(
        ast.parse("str(shared)", mode="eval").body, include_attributes=False)
    assert isinstance(argv.elts[9], ast.Starred)
    assert ast.dump(argv.elts[9].value, include_attributes=False) == ast.dump(
        ast.parse("map(str, snapshot['paths'])", mode="eval").body, include_attributes=False)
    assert [(node.arg, ast.dump(node.value, include_attributes=False))
            for node in matches[0].keywords] == [
                ("pass_fds", ast.dump(ast.parse("snapshot['descriptors']", mode="eval").body,
                                     include_attributes=False))]
    verifier = ast.parse(complete_block(source, "verify_static_link"))
    actual = [ast.dump(node, include_attributes=False) for node in ast.walk(verifier)
              if isinstance(node, ast.Assert)]
    required = (
        'assert commands[0]["arguments"][:9] == [saved["tools"]["ld"]["path"], '
        '"-shared", "--no-undefined", "-Bsymbolic", "--hash-style=gnu", '
        '"-z", "noexecstack", "-o", shared]',
        'assert len(commands[0]["arguments"]) == 10',
        'assert re.fullmatch(r"/proc/self/fd/[0-9]+", commands[0]["arguments"][9])',
    )
    for text in required:
        wanted = ast.dump(ast.parse(text).body[0], include_attributes=False)
        assert actual.count(wanted) == 1
    return {"linker_flags": ["-shared", "--no-undefined", "-Bsymbolic", "--hash-style=gnu",
                             "-z", "noexecstack", "-o"],
            "recorded_argument_count": 10, "sealed_descriptor_argument": 9}


def check_campaign_alignment_contract(source):
    """Parse the preserved alignment rule and its two consumers without executing them."""
    expected = '''def campaign_alignments(subject):
    return ALIGNMENTS if any(code in (6, 7) for row in subject["exports"]
                             for code in row["parameter_codes"]) else (0,)'''
    actual = complete_block(source, "campaign_alignments")
    assert ast.dump(ast.parse(actual), include_attributes=False) == ast.dump(
        ast.parse(expected), include_attributes=False)
    assignments = [node for node in ast.parse(source).body
                   if isinstance(node, ast.Assign)
                   and any(isinstance(target, ast.Name) and target.id == "ALIGNMENTS"
                           for target in node.targets)]
    assert len(assignments) == 1 and ast.literal_eval(assignments[0].value) == (0, 1)
    expected_assignment = ast.parse("alignments = campaign_alignments(subject)").body[0]
    for name in ("run_host", "verify_host"):
        block = ast.parse(complete_block(source, name))
        matches = [node for node in ast.walk(block)
                   if isinstance(node, ast.Assign)
                   and ast.dump(node, include_attributes=False) == ast.dump(
                       expected_assignment, include_attributes=False)]
        assert len(matches) == 1
        assert not any(isinstance(node, ast.Name) and node.id == "ALIGNMENTS"
                       for node in ast.walk(block))
    return {"scalar_only": [0], "contains_borrowed_view": [0, 1],
            "native_function_executed": False}




def restore_r8_native(source):
    """Invert the four scalar-only additions and bind the complete published R8."""
    restored = source
    for old, new in reversed(SCALARS_NATIVE_EDITS):
        assert restored.count(new) == 1
        restored = restored.replace(new, old, 1)
    assert static.git_blob(restored.encode()) == SCALARS_PREVIOUS_NATIVE_GIT
    return restored


def pure_scalar_data_reader(source, root):
    nodes = [node for node in ast.parse(source).body
             if isinstance(node, ast.FunctionDef) and node.name == "ktime_scalars_author_data_paths"]
    assert len(nodes) == 1 and not nodes[0].decorator_list
    namespace = {"ROOT": root, "Path": Path, "stat": stat, "sha": static.sha,
                 "static_admission": static,
                 "KTIME_SCALARS_AUTHOR_DATA_PINS": literal_assignment(source, "KTIME_SCALARS_AUTHOR_DATA_PINS")}
    exec(compile(ast.Module(body=nodes, type_ignores=[]),
                 "exact-ktime-scalar-file-reader.pure-control", "exec"), namespace)
    return namespace["ktime_scalars_author_data_paths"]


def pure_scalar_entry_filesystem(source):
    names = {"under", "identity", "require_root_output", "read_inputs",
             "inventory", "copy_stage", "exact_tests"}
    nodes = [node for node in ast.parse(source).body
             if isinstance(node, ast.FunctionDef) and node.name in names]
    assert {node.name for node in nodes} == names
    assert all(not node.decorator_list for node in nodes)
    namespace = {"Path": Path, "stat": stat, "hashlib": hashlib, "ast": ast,
                 "SOURCE_PINS": literal_assignment(source, "SOURCE_PINS"),
                 "IDENTITY_FIELDS": literal_assignment(source, "IDENTITY_FIELDS"),
                 "EXPECTED_TESTS": literal_assignment(source, "EXPECTED_TESTS")}
    exec(compile(ast.Module(body=nodes, type_ignores=[]),
                 "exact-scalar-stage-filesystem-functions.pure-control", "exec"), namespace)
    return namespace

def restore_published_ktime_native(source):
    """First restore R8, then invert its three data edits to the complete public file."""
    restored = restore_r8_native(source)
    for old, new in reversed(KTIME_DATA_EDITS):
        assert restored.count(new) == 1
        restored = restored.replace(new, old, 1)
    assert static.git_blob(restored.encode()) == PUBLISHED_KTIME_NATIVE_GIT
    return restored


def restore_r7_native(source):
    """Also invert both already-published registry additions; bind complete R7."""
    restored = restore_published_ktime_native(source)
    for old, new in reversed(KTIME_PUBLIC_REGISTRY_EDITS):
        assert restored.count(new) == 1
        restored = restored.replace(new, old, 1)
    assert static.git_blob(restored.encode()) == R7_NATIVE_GIT
    return restored


def literal_assignment(source, name):
    values = [node.value for node in ast.parse(source).body
              if isinstance(node, ast.Assign) and
              any(isinstance(target, ast.Name) and target.id == name for target in node.targets)]
    assert len(values) == 1, name
    return ast.literal_eval(values[0])


def pure_ktime_reader(source, root):
    # Execute only the complete reviewed file-data reader in a private namespace.
    # The production module, its imports, registry and all machine paths remain unexecuted.
    nodes = [node for node in ast.parse(source).body
             if isinstance(node, ast.FunctionDef) and node.name == "ktime_author_data_paths"]
    assert len(nodes) == 1 and not nodes[0].decorator_list
    namespace = {"ROOT": root, "Path": Path, "stat": stat, "sha": static.sha,
                 "static_admission": static,
                 "KTIME_AUTHOR_DATA_PINS": literal_assignment(source, "KTIME_AUTHOR_DATA_PINS")}
    exec(compile(ast.Module(body=nodes, type_ignores=[]),
                 "exact-ktime-file-reader.pure-control", "exec"), namespace)
    return namespace["ktime_author_data_paths"]


def copy_ktime_data(root, native_source):
    paths = []
    for pin in literal_assignment(native_source, "KTIME_AUTHOR_DATA_PINS"):
        destination = root / pin["path"]
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes((ROOT / pin["path"]).read_bytes())
        destination.chmod(pin["mode"])
        paths.append(destination)
    return paths


def inputs():
    return sorted({Path(__file__).resolve(), ROOT / "tests/linux_time64_native.py",
                   ROOT / "tests/linux_time64_native_static.py", ROOT / static.PARENT,
                   *(ROOT / relative for relative in COMPONENT_ABIS.values()),
                   ROOT / static.JIFFIES_PINS["source"]["path"],
                   ARCHIVE, ROOT / "tools/hia_ordinary_elf.py",
                   *(ROOT / name for name in CONTROL_PINS),
                   *(ROOT / row["path"] for row in FAILED_LINK_FIXTURES.values()),
                   *(ROOT / relative for relative in KTIME_CONTROL_PINS),
                   *(ROOT / relative for relative in SCALARS_SOURCE_PINS),
                   *(ROOT / relative for relative in SCALARS_ENTRY_PINS)})



def restore_order_source(source, edits, wanted):
    """Invert the exact current additions, then bind the complete immutable parent."""
    assert type(source) is str
    restored = source
    for edit in reversed(edits):
        at = edit["offset"]
        assert restored[at:at + len(edit["new"])] == edit["new"]
        restored = restored[:at] + edit["old"] + restored[at + len(edit["new"]):]
    assert static.git_blob(restored.encode()) == wanted
    return restored


def restore_order_native(source):
    return restore_order_source(source, ORDER_NATIVE_EDITS, ORDER_PREVIOUS_NATIVE_GIT)


def restore_order_static(source):
    return restore_order_source(source, ORDER_STATIC_EDITS, ORDER_PREVIOUS_STATIC_GIT)


def complete_control_methods(source):
    source = normalize_leaf_make_method(source)
    tree = ast.parse(source)
    classes = [n for n in tree.body if isinstance(n, ast.ClassDef)
               and n.name == "StaticAdmissionControls"]
    assert len(classes) == 1
    lines = source.splitlines(keepends=True)
    return {n.name: "".join(lines[n.lineno - 1:n.end_lineno])
            for n in classes[0].body if isinstance(n, ast.FunctionDef)
            and n.name.startswith("test_")}


def all_inputs():
    """The retained 49-input set plus every new source-data dependency."""
    return sorted(set(inputs()) | {ROOT / name for name in ORDER_SOURCE_PINS}
                  | {ROOT / ORDER_CONTROL_PARENT["path"]})


def pure_order_data_reader(source, root):
    nodes = [n for n in ast.parse(source).body if isinstance(n, ast.FunctionDef)
             and n.name == "ktime_order_author_data_paths"]
    assert len(nodes) == 1 and not nodes[0].decorator_list
    namespace = {"ROOT": root, "Path": Path, "stat": stat, "sha": static.sha,
                 "static_admission": static,
                 "KTIME_ORDER_AUTHOR_DATA_PINS": literal_assignment(source, "KTIME_ORDER_AUTHOR_DATA_PINS")}
    exec(compile(ast.Module(body=nodes, type_ignores=[]),
                 "exact-order-data-reader.pure-control", "exec"), namespace)
    return namespace["ktime_order_author_data_paths"]


def pure_order_byte_reader(source, root):
    nodes = [n for n in ast.parse(source).body if isinstance(n, ast.FunctionDef)
             and n.name == "checked_order_records"]
    assert len(nodes) == 1 and not nodes[0].decorator_list
    namespace = {"ROOT": root, "Path": Path}
    exec(compile(ast.Module(body=nodes, type_ignores=[]),
                 "exact-order-source-abi-reader.pure-control", "exec"), namespace)
    return namespace["checked_order_records"]


def pure_order_observer(source):
    names = {"validate_cases", "campaign_alignments", "guard",
             "validate_observation", "encoded_arguments"}
    nodes = [n for n in ast.parse(source).body if isinstance(n, ast.FunctionDef)
             and n.name in names]
    assert {n.name for n in nodes} == names and all(not n.decorator_list for n in nodes)
    namespace = {"ALIGNMENTS": literal_assignment(source, "ALIGNMENTS"),
                 "GUARD": literal_assignment(source, "GUARD")}
    exec(compile(ast.Module(body=nodes, type_ignores=[]),
                 "exact-scalar-observation-functions.pure-control", "exec"), namespace)
    return namespace


def snapshot():
    result = {}
    for path in all_inputs():
        assert path.is_file() and not path.is_symlink()
        raw = path.read_bytes()
        result[path.relative_to(ROOT).as_posix()] = {
            "bytes": len(raw), "sha256": static.sha(raw), "git_blob": static.git_blob(raw),
            "mode": path.stat().st_mode & 0o777}
    return result



# All three leaves are checked on the actual current source. The historical
# class retains its complete 45 methods and receives the exact order ancestor.
THREE_NATIVE_GIT = "5ac8c33b60b2685c8d5c82cca8d61e1be58ab277"
THREE_ORDER_NATIVE_GIT = "26a58af95cad7a023decd2f4ce6b56df8dc6f148"
THREE_PAIR_NATIVE_GIT = "aabd6da5abd05410bdef1daca0632a52924ff2fa"
THREE_STATIC_GIT = "8ee2dcae191015a71a8301a4559e853da09a16a6"
THREE_PAIR_EDITS = [{'old': '    "ktime_order": "linux_ktime_order_v1",\n', 'new': '    "ktime_order": "linux_ktime_order_v1",\n    "ktime_set": "linux_ktime_set_v1",\n    "ktime_add_safe": "linux_ktime_add_safe_v1",\n'}, {'old': '    "ktime_order": ("linux_ktime_order_native_cases", "linux_ktime_order_native_cases"),\n', 'new': '    "ktime_order": ("linux_ktime_order_native_cases", "linux_ktime_order_native_cases"),\n    "ktime_set": ("linux_ktime_set_native_cases", "linux_ktime_set_native_cases"),\n'}, {'old': 'def sha(raw):\n', 'new': 'KTIME_SET_ADD_SAFE_AUTHOR_DATA_PINS = (\n    {\n        "path": "compatibility/hia-link-disjoint-toolchain-lock.json",\n        "bytes": 4436,\n        "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f",\n        "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04",\n        "mode": 420\n    },\n    {\n        "path": "src/linux_ktime_order_v1.hepta",\n        "bytes": 1589,\n        "git_blob": "75c9d406932ce08f9b860eca087eb98d181d1707",\n        "sha256": "dd79981d3932688d9b459a699bbdd5470b4e36e4c980f0a947d972c5a113e5ce",\n        "mode": 420\n    },\n    {\n        "path": "tests/fixtures/linux_ktime_units_v1/generate_hia_selfhost.py.txt",\n        "bytes": 86483,\n        "git_blob": "5a509c2592420c6fcb869be2dc41da2e1630a419",\n        "sha256": "3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0",\n        "mode": 420\n    },\n    {\n        "path": "tests/fixtures/linux_ktime_units_v1/hia_selfhost_signed.py.txt",\n        "bytes": 3642,\n        "git_blob": "d831a704c6e21eb9d2bcf145d18a229c53916b5d",\n        "sha256": "eb3140aed200e975f613b68b9e4d386dd3a8343596439dfa747646e93c40b555",\n        "mode": 420\n    },\n)\n\n\ndef sha(raw):\n'}, {'old': 'def source_paths(subject):\n', 'new': 'def ktime_set_add_safe_author_data_paths(subject):\n    """Bind the four complete author data files shared by these two scalar leaves."""\n    if subject["name"] not in ("ktime_set", "ktime_add_safe"):\n        return set()\n    paths = set()\n    for pin in KTIME_SET_ADD_SAFE_AUTHOR_DATA_PINS:\n        relative = Path(pin["path"])\n        assert not relative.is_absolute() and ".." not in relative.parts\n        path = ROOT / relative\n        assert path.resolve() == path and path.is_file() and not path.is_symlink()\n        raw = path.read_bytes()\n        assert len(raw) == pin["bytes"] and sha(raw) == pin["sha256"]\n        assert static_admission.git_blob(raw) == pin["git_blob"]\n        assert stat.S_IMODE(path.stat().st_mode) == pin["mode"]\n        paths.add(path)\n    assert len(paths) == len(KTIME_SET_ADD_SAFE_AUTHOR_DATA_PINS) == 4\n    return paths\n\n\ndef source_paths(subject):\n'}, {'old': '    paths.update(ktime_order_author_data_paths(subject))\n', 'new': '    paths.update(ktime_order_author_data_paths(subject))\n    paths.update(ktime_set_add_safe_author_data_paths(subject))\n'}]
THREE_DELTA_EDITS = [{'old': '    "ktime_add_safe": "linux_ktime_add_safe_v1",\n', 'new': '    "ktime_add_safe": "linux_ktime_add_safe_v1",\n    "ktime_delta": "linux_ktime_delta_v1",\n'}, {'old': '    "ktime_set": ("linux_ktime_set_native_cases", "linux_ktime_set_native_cases"),\n', 'new': '    "ktime_set": ("linux_ktime_set_native_cases", "linux_ktime_set_native_cases"),\n    "ktime_delta": ("linux_ktime_delta_native_cases", "linux_ktime_delta_native_cases"),\n'}, {'old': 'def sha(raw):\n', 'new': 'KTIME_DELTA_AUTHOR_DATA_PINS = (\n    {\n        "path": "tests/fixtures/linux_ktime_delta_v1/generate_hia_selfhost.py.txt",\n        "bytes": 86483,\n        "sha256": "3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0",\n        "git_blob": "5a509c2592420c6fcb869be2dc41da2e1630a419",\n        "mode": 420\n    },\n    {\n        "path": "tests/fixtures/linux_ktime_delta_v1/hia_selfhost_signed.py.txt",\n        "bytes": 3642,\n        "sha256": "eb3140aed200e975f613b68b9e4d386dd3a8343596439dfa747646e93c40b555",\n        "git_blob": "d831a704c6e21eb9d2bcf145d18a229c53916b5d",\n        "mode": 420\n    },\n    {\n        "path": "compatibility/hia-link-disjoint-toolchain-lock.json",\n        "bytes": 4436,\n        "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04",\n        "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f",\n        "mode": 420\n    },\n    {\n        "path": "src/linux_ktime_units_v1.hepta",\n        "bytes": 5278,\n        "sha256": "79a65870741481189201a10d1cf5eac1d43d267ff88f1868353e16831648f36d",\n        "git_blob": "6596b3f8b21e83a563569c7aa0aee4a995cccbdd",\n        "mode": 420\n    },\n    {\n        "path": "compatibility/native-linux-ktime-units-v1-abi.json",\n        "bytes": 5845,\n        "sha256": "98865ba52eb5dabfde8b2ec0251a0907b95cab3760ffffec03caeb8262e3c312",\n        "git_blob": "cb580b9b44493a3af2bf58a7c5441c7169070ab3",\n        "mode": 420\n    },\n    {\n        "path": "tests/fixtures/linux_ktime_delta_v1/units_interpreter.py.txt",\n        "bytes": 12525,\n        "sha256": "ebeb0a0ce499d858d5c704e6bd4bd98a19ecb8d39e8d852a02ff292284a6b1e8",\n        "git_blob": "2ad646632fb785ad0b105103596a2380d41f731d",\n        "mode": 420\n    },\n)\n\n\ndef sha(raw):\n'}, {'old': 'def source_paths(subject):\n', 'new': 'def ktime_delta_author_data_paths(subject):\n    """Read the delta leaf\'s six pinned author data files without executing them."""\n    if subject["name"] != "ktime_delta":\n        return set()\n    paths = set()\n    for pin in KTIME_DELTA_AUTHOR_DATA_PINS:\n        relative = Path(pin["path"])\n        assert not relative.is_absolute() and ".." not in relative.parts\n        path = ROOT / relative\n        assert path.resolve() == path and path.is_file() and not path.is_symlink()\n        raw = path.read_bytes()\n        assert len(raw) == pin["bytes"] and sha(raw) == pin["sha256"]\n        assert static_admission.git_blob(raw) == pin["git_blob"]\n        assert stat.S_IMODE(path.stat().st_mode) == pin["mode"]\n        paths.add(path)\n    assert len(paths) == len(KTIME_DELTA_AUTHOR_DATA_PINS) == 6\n    return paths\n\n\n\ndef source_paths(subject):\n'}, {'old': '    paths.update(ktime_set_add_safe_author_data_paths(subject))\n', 'new': '    paths.update(ktime_set_add_safe_author_data_paths(subject))\n    paths.update(ktime_delta_author_data_paths(subject))\n'}]
THREE_SOURCE_PINS = {'compatibility/hia-link-disjoint-toolchain-lock.json': {'bytes': 4436, 'sha256': 'c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04', 'git_blob': 'a4b8a2a59ba99c11187cd93c8b0ca402088cd28f', 'mode': 420}, 'compatibility/native-linux-ktime-add-safe-v1-abi.json': {'bytes': 1823, 'sha256': 'dd42312729fb78557c8a03dc646c9039bf31c04c1c2d902770e3021701342110', 'git_blob': 'fd382934400a01c92e82bd1309508b84a5634396', 'mode': 420}, 'compatibility/native-linux-ktime-add-safe-v1-linux-source-lock.json': {'bytes': 8256, 'sha256': '4ef6fe7ba245cd8ab38f1f6eae49462c89478005ca697e0181f518f0dbe10097', 'git_blob': 'df82d3a449b766c06291ef2b9ec5e224c851d4ec', 'mode': 420}, 'compatibility/native-linux-ktime-delta-v1-abi.json': {'bytes': 7113, 'sha256': '1fe140a81a2c792ef9b89daf91f0fb73bbfa3dd7966c5524817356c99667b6eb', 'git_blob': 'b39dca8faf6a7acbc44ae188673929118eaf7a05', 'mode': 420}, 'compatibility/native-linux-ktime-delta-v1-linux-source-lock.json': {'bytes': 6780, 'sha256': '0f8391ab88c0e3d9c388f5784ad4835af556634b1946c684bc95b67df7068ad3', 'git_blob': '1ba54abcc85a8e65393874f027d2ff1754bfb0b1', 'mode': 420}, 'compatibility/native-linux-ktime-set-v1-abi.json': {'bytes': 1981, 'sha256': '30c4f7be43bd93604a59b25cb3bde00af7680b60d40f56a7e75e465bdf44ec96', 'git_blob': 'e8d424ab770064e6b2fc53418294469375e52a68', 'mode': 420}, 'compatibility/native-linux-ktime-set-v1-linux-source-lock.json': {'bytes': 8685, 'sha256': 'f136a71f9b7150170832ac7f6d318cb6a343b031d6c4b4953f4e04a4d6073b2c', 'git_blob': '1fcea1a714d3d8570c1072dd96b2dc4f5d9263c1', 'mode': 420}, 'compatibility/native-linux-ktime-units-v1-abi.json': {'bytes': 5845, 'sha256': '98865ba52eb5dabfde8b2ec0251a0907b95cab3760ffffec03caeb8262e3c312', 'git_blob': 'cb580b9b44493a3af2bf58a7c5441c7169070ab3', 'mode': 420}, 'src/linux_ktime_add_safe_v1.hepta': {'bytes': 1188, 'sha256': 'e00c810fb366814c6f401cfbaece8d8b17390704a6defe66f98b6244e27650d0', 'git_blob': '4e53a2202828dd3503eb8a18dbed42c368c47b97', 'mode': 420}, 'src/linux_ktime_delta_v1.hepta': {'bytes': 5776, 'sha256': '0d1cb950649d913f66f0aecfdb9a20c143842ea7ae7010e42ab4f8c25fc8ce2e', 'git_blob': '768d887f966b3dae1214a7a60f8858dee6251fa5', 'mode': 420}, 'src/linux_ktime_set_v1.hepta': {'bytes': 783, 'sha256': 'a92c713d265e1d10cfbbf9a3f99e00b7bbbf2eb1aeb21984836c44acfd825d2e', 'git_blob': '7a8d29052afeaf15b689fadb4c88492e9b14e909', 'mode': 420}, 'src/linux_ktime_units_v1.hepta': {'bytes': 5278, 'sha256': '79a65870741481189201a10d1cf5eac1d43d267ff88f1868353e16831648f36d', 'git_blob': '6596b3f8b21e83a563569c7aa0aee4a995cccbdd', 'mode': 420}, 'tests/fixtures/linux_ktime_delta_v1/generate_hia_selfhost.py.txt': {'bytes': 86483, 'sha256': '3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0', 'git_blob': '5a509c2592420c6fcb869be2dc41da2e1630a419', 'mode': 420}, 'tests/fixtures/linux_ktime_delta_v1/hia_selfhost_signed.py.txt': {'bytes': 3642, 'sha256': 'eb3140aed200e975f613b68b9e4d386dd3a8343596439dfa747646e93c40b555', 'git_blob': 'd831a704c6e21eb9d2bcf145d18a229c53916b5d', 'mode': 420}, 'tests/fixtures/linux_ktime_delta_v1/units_interpreter.py.txt': {'bytes': 12525, 'sha256': 'ebeb0a0ce499d858d5c704e6bd4bd98a19ecb8d39e8d852a02ff292284a6b1e8', 'git_blob': '2ad646632fb785ad0b105103596a2380d41f731d', 'mode': 420}, 'tests/linux_ktime_add_safe_v1_cases.py': {'bytes': 1776, 'sha256': 'f8fa680b81783265c6c3b62b84f84949c73734d0b916d798fca6c727304ddbfe', 'git_blob': '4dfc94c5747061dc3f2d9005372f56a77128d77d', 'mode': 420}, 'tests/linux_ktime_add_safe_v1_reference.py': {'bytes': 899, 'sha256': 'a169726d4f9b5193bab5d968fb0cf05a9cc56f488128007e9755b0e13d8d6494', 'git_blob': '2fb4906dff979ba8cebe16ced915663837af124b', 'mode': 420}, 'tests/linux_ktime_delta_native_cases.py': {'bytes': 3182, 'sha256': 'db6b1f837b1d7b2141e4ab2f120eb4be0b5b1c5f2134430054bc06659b618837', 'git_blob': '3d54320c7c0b4e41bb259b7d7b6c54300cf142c3', 'mode': 420}, 'tests/linux_ktime_delta_v1_cases.py': {'bytes': 4413, 'sha256': '4393f3a311ad8636ec5ac26721eae6d424a59f20cad3569182d942c795387e68', 'git_blob': '4c7289de026ebef8925742426fb70cf6985dae50', 'mode': 420}, 'tests/linux_ktime_delta_v1_reference.py': {'bytes': 2471, 'sha256': '625bf0567ac65fc93a25070fda19bc772a9693e519561c185ce547381d399327', 'git_blob': '4f64f17e8735e67b4b186a68d943412add5742f7', 'mode': 420}, 'tests/linux_ktime_set_native_cases.py': {'bytes': 1332, 'sha256': '16c63b1a3e9d55b2e086a7e01a8ad1a4606bd98a750f45be641bff307f0adbe3', 'git_blob': 'c8ada9f8cbe48706ff238a8e39ccc1aef0562df7', 'mode': 420}, 'tests/linux_ktime_set_v1_cases.py': {'bytes': 1888, 'sha256': 'b3d27e169eba64f328a7317614bd8a65ca5e1639d154dda2eac54dfc02ede39d', 'git_blob': '18ecc46f1d93d895ba77cd945788a4ecfbabb136', 'mode': 420}, 'tests/linux_ktime_set_v1_reference.py': {'bytes': 958, 'sha256': '7ce0a5bc12e841a68cb168744ef74a6059175f70b9e9908f393ee38402bb654c', 'git_blob': 'e4f0e46cf1c2e41f0fa3373c2307d1f578e851a3', 'mode': 420}, 'tests/linux_reference/ktime_add_safe_locked/kernel/time/hrtimer.c': {'bytes': 79019, 'sha256': 'c0d90e9ca887aade1f4173b8a1ba0f24464bcc458cc18472bd6652bd60c93991', 'git_blob': 'cbf1693c86b3873f6ac5ed04bae7edccee485f88', 'mode': 420}, 'tests/linux_reference/ktime_delta_locked/Documentation/atomic_t.txt': {'bytes': 10220, 'sha256': '717673f723f57ea07ca03d919e2a21e8fc2ce8c8808d3a1c6a9c36ae79885fe0', 'git_blob': 'bee3b1bca9a7b46bcf9911f036c3280e77b4405a', 'mode': 420}, 'tests/linux_reference/ktime_delta_locked/Documentation/core-api/wrappers/atomic_t.rst': {'bytes': 321, 'sha256': '80a32b6b052d30b3ae87b500275e2f5b8b3243ee5e91cea9ad5909b21bdd7b10', 'git_blob': 'ed109a964c778914d0b1641d201f65cb6e94ea8c', 'mode': 420}, 'tests/linux_reference/ktime_delta_locked/Makefile': {'bytes': 81061, 'sha256': 'a22fc6cb004a4379d2675514a9b90d3a13798d1d9284690ca80253b54c4a8d77', 'git_blob': '05c5b682ad50889915dcd3dd242e9eb00ae5d4a8', 'mode': 420}, 'tests/linux_reference/ktime_delta_locked/arch/x86/include/uapi/asm/bitsperlong.h': {'bytes': 321, 'sha256': '8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43', 'git_blob': '5d72c84588388793d0d54a21b8252c48af3347d6', 'mode': 420}, 'tests/linux_reference/ktime_delta_locked/include/asm-generic/bitsperlong.h': {'bytes': 1466, 'sha256': '58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b', 'git_blob': '90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0', 'mode': 420}, 'tests/linux_reference/ktime_delta_locked/include/asm-generic/int-ll64.h': {'bytes': 863, 'sha256': '6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a', 'git_blob': 'a248545f1e18ca3919a3971fa2df23ec09194807', 'mode': 420}, 'tests/linux_reference/ktime_delta_locked/include/linux/ktime.h': {'bytes': 5542, 'sha256': '760577ab19ee8552aeb822ae1a1114b0caa3b5e6e821063eb52b1fc4f2d6816a', 'git_blob': 'f247e564602fcc0614d8f1cf08e340dfa280c381', 'mode': 420}, 'tests/linux_reference/ktime_delta_locked/include/linux/types.h': {'bytes': 7039, 'sha256': 'd3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6', 'git_blob': '53e0adca4b9fb516e5b7bbcaadeced855fa567b2', 'mode': 420}, 'tests/linux_reference/ktime_delta_locked/include/uapi/asm-generic/bitsperlong.h': {'bytes': 1107, 'sha256': 'fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6', 'git_blob': 'fadb3f857f2855db40dca88333d977e6a51b4c11', 'mode': 420}, 'tests/linux_reference/ktime_delta_locked/include/uapi/asm-generic/int-ll64.h': {'bytes': 879, 'sha256': 'faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc', 'git_blob': '1ed06964257c384b9a8cb0df90a650d043f8f232', 'mode': 420}, 'tests/linux_reference/ktime_delta_locked/include/uapi/linux/types.h': {'bytes': 2035, 'sha256': 'f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd', 'git_blob': '48b933938877d95d6c2a412ed2d7b2e62ace2797', 'mode': 420}, 'tests/linux_reference/ktime_delta_locked/include/vdso/time64.h': {'bytes': 426, 'sha256': '7bea2fb74771207f25d0d7659867388c65b74479e0aa7903c4ad0c7e8fac5834', 'git_blob': 'b40cfa2aa33c8dea1aa431cdf7af97ab45b7f9fb', 'mode': 420}, 'tests/linux_reference/time64_locked/include/linux/time64.h': {'bytes': 4793, 'sha256': '4cc08243de589f85df68411aa998af561e77fb7c3ed024dfc2ed7738606ce1b1', 'git_blob': '9934331c7b86b7fb981c7aec0494ac2f5e72977e', 'mode': 420}, 'tools/author_linux_ktime_add_safe_v1.py': {'bytes': 17133, 'sha256': 'ce3c8fb2010e54c6d79f45c109e1c0ae6ed04b9a4fd5d9691f03d7251e1d90b2', 'git_blob': 'b357d7a79a4e66dff6cf2718a0490c4df2909e8d', 'mode': 420}, 'tools/author_linux_ktime_delta_v1.py': {'bytes': 21993, 'sha256': 'bf6fe9c7bf76ad218166429bbb2e3915eea8c4640c644b4d1e3bfc743ac8fd61', 'git_blob': 'bb1bdf010bfb6262e264d1151ebc51114c3262a7', 'mode': 420}, 'tools/author_linux_ktime_set_v1.py': {'bytes': 17333, 'sha256': '1129dc062be42f3db083ddd5c8d9fd437a3a5d765e663e3c3bf939f9b6dcd03f', 'git_blob': 'a85546e2cf12bb09ae96f5358ccdece414d94fb8', 'mode': 420}}
THREE_CONTROL_PARENT = {'path': 'tests/fixtures/linux_ktime_three_leaf_native_integration/test_linux_time64_native_static.order.py.txt', 'bytes': 139029, 'sha256': '8a2bb5ccaf9edc087faa5638818ef21f67641a6ff9e84cf90bb76d9bcc1d63ab', 'git_blob': 'bb6ecf302bc917815e31ea3e57bf1eded29bf360', 'mode': 420}
THREE_DOC = "docs/native-linux-ktime-three-leaf-integration.md"
THREE_NAMES = ("ktime_set", "ktime_add_safe", "ktime_delta")
THREE_EXPORTS = {
    "ktime_set": ("native_linux_ktime_set_v1",),
    "ktime_add_safe": ("native_linux_ktime_add_safe_v1",),
    "ktime_delta": ("native_linux_ktime_us_delta_v1", "native_linux_ktime_ms_delta_v1"),
}


def restore_three_leaf_native(source):
    restored = source
    for stage, wanted in ((THREE_DELTA_EDITS, THREE_PAIR_NATIVE_GIT),
                          (THREE_PAIR_EDITS, THREE_ORDER_NATIVE_GIT)):
        for edit in reversed(stage):
            assert restored.count(edit["new"]) == 1
            restored = restored.replace(edit["new"], edit["old"], 1)
        assert static.git_blob(restored.encode()) == wanted
    return restored


def three_inputs():
    return sorted(set(all_inputs()) | {ROOT / name for name in THREE_SOURCE_PINS}
                  | {ROOT / THREE_CONTROL_PARENT["path"], ROOT / THREE_DOC})


def three_snapshot():
    result = {}
    for path in three_inputs():
        assert path.is_file() and not path.is_symlink()
        raw = path.read_bytes()
        result[path.relative_to(ROOT).as_posix()] = {
            "bytes": len(raw), "sha256": static.sha(raw),
            "git_blob": static.git_blob(raw), "mode": stat.S_IMODE(path.stat().st_mode)}
    return result


def pure_three_leaf_functions(source, root):
    """Only named complete scalar/data functions; no production module import."""
    import importlib
    names = {"component", "locked_linux_paths", "ktime_set_add_safe_author_data_paths",
             "ktime_delta_author_data_paths", "expected_records", "validate_cases",
             "campaign_alignments", "guard", "validate_observation", "encoded_arguments"}
    nodes = [node for node in ast.parse(source).body
             if isinstance(node, ast.FunctionDef) and node.name in names]
    assert {node.name for node in nodes} == names and len(nodes) == len(names)
    assert all(not node.decorator_list for node in nodes)
    namespace = {"ROOT": root, "Path": Path, "stat": stat, "json": json,
                 "re": static.re, "sha": static.sha, "importlib": importlib,
                 "static_admission": static}
    for name in ("COMPONENTS", "CORPUS_MODULES", "KINDS", "RESULT_KINDS",
                 "ALIGNMENTS", "GUARD", "KTIME_SET_ADD_SAFE_AUTHOR_DATA_PINS",
                 "KTIME_DELTA_AUTHOR_DATA_PINS"):
        namespace[name] = literal_assignment(source, name)
    exec(compile(ast.Module(body=nodes, type_ignores=[]),
                 "exact-three-leaf-scalar-data-functions.pure-control", "exec"), namespace)
    return namespace


def three_author_pins(component):
    path = ROOT / "tools" / ("author_linux_" + component + "_v1.py")
    tree = ast.parse(path.read_bytes())
    nodes = [node.value for node in tree.body if isinstance(node, ast.Assign)
             and any(isinstance(target, ast.Name) and target.id == "PINS" for target in node.targets)]
    assert len(nodes) == 1
    value = nodes[0]
    if component == "ktime_delta":
        assert isinstance(value, ast.List)
        rows = ast.literal_eval(value)
    else:
        call = value
        assert isinstance(call, ast.Call) and len(call.args) == 1 and not call.keywords
        assert ast.dump(call.func) == ast.dump(ast.parse("json.loads", mode="eval").body)
        rows = json.loads(ast.literal_eval(call.args[0]))
    assert type(rows) is list and len({row["path"] for row in rows}) == len(rows)
    return rows


def three_copy_pins(root, pins):
    paths = []
    for pin in pins:
        target = root / pin["path"]
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes((ROOT / pin["path"]).read_bytes())
        target.chmod(pin["mode"])
        paths.append(target)
    return paths


def three_model_journal(component, subject, functions, rows):
    """Full raw words and synthetic recorder fields, never machine observations."""
    counts = dict.fromkeys(THREE_EXPORTS[component], 0)
    values = set()
    with (OUTPUT / (component + "-model-observer.jsonl")).open("w", encoding="utf-8") as stream:
        for case in rows:
            result, after = subject["cases"].expected(case)
            assert type(result) is int and 0 <= result < (1 << 64)
            assert tuple(after) == tuple(case["args"])
            observation = {"id": case["id"], "entry": case["entry"], "alignment": 0,
                           "result": result,
                           "arguments": functions["encoded_arguments"](case["args"]), "roots": []}
            assert functions["validate_observation"](case, 0, observation, subject) == 0
            counts[case["entry"]] += 1
            values.add(result)
            stream.write(json.dumps({"kind": "pure-model-synthetic-observation",
                                      "case": case, "reference_result": result,
                                      "observation": observation}, sort_keys=True) + "\n")
    assert sum(counts.values()) == len(rows)
    static.write_json(OUTPUT / (component + "-model-observer-summary.json"), {
        "component": component, "vectors": len(rows), "counts_by_export": counts,
        "scope": "independent integer model and synthetic recorder, not native calls",
        "new_native_calls": 0, "new_library_loads": 0})
    return values



# Current clocksource checks use the actual candidate. The older 56 controls
# preserve their assertions on exact ancestors; the Make/CI method is extended
# explicitly, then inverted only for historical method comparisons.
CLOCK_NATIVE_GIT = "115c9e277ea5955e5e4f543a229530b25d4eaf03"
CLOCK_NATIVE_PARENT_GIT = THREE_NATIVE_GIT
CLOCK_NATIVE_EDITS = [
  {
    "old": "    \"ktime_delta\": \"linux_ktime_delta_v1\",\n",
    "new": "    \"ktime_delta\": \"linux_ktime_delta_v1\",\n    \"clocksource_delta\": \"linux_clocksource_delta_v1\",\n"
  },
  {
    "old": "    \"ktime_delta\": (\"linux_ktime_delta_native_cases\", \"linux_ktime_delta_native_cases\"),\n",
    "new": "    \"ktime_delta\": (\"linux_ktime_delta_native_cases\", \"linux_ktime_delta_native_cases\"),\n    \"clocksource_delta\": (\"linux_clocksource_delta_native_cases\", \"linux_clocksource_delta_native_cases\"),\n"
  },
  {
    "old": "def source_paths(subject):\n",
    "new": "def clocksource_delta_author_data_paths(subject):\n    \"\"\"Bind the four shared source-data pins used by this supplied-u64 leaf.\"\"\"\n    if subject[\"name\"] != \"clocksource_delta\":\n        return set()\n    paths = set()\n    for pin in KTIME_SET_ADD_SAFE_AUTHOR_DATA_PINS:\n        relative = Path(pin[\"path\"])\n        assert not relative.is_absolute() and \"..\" not in relative.parts\n        path = ROOT / relative\n        assert path.resolve() == path and path.is_file() and not path.is_symlink()\n        raw = path.read_bytes()\n        assert len(raw) == pin[\"bytes\"] and sha(raw) == pin[\"sha256\"]\n        assert static_admission.git_blob(raw) == pin[\"git_blob\"]\n        assert stat.S_IMODE(path.stat().st_mode) == pin[\"mode\"]\n        paths.add(path)\n    assert len(paths) == len(KTIME_SET_ADD_SAFE_AUTHOR_DATA_PINS) == 4\n    return paths\n\n\ndef source_paths(subject):\n"
  },
  {
    "old": "    paths.update(ktime_delta_author_data_paths(subject))\n",
    "new": "    paths.update(ktime_delta_author_data_paths(subject))\n    paths.update(clocksource_delta_author_data_paths(subject))\n"
  }
]
CLOCK_MAKE_PARENT_GIT = "4d51ed141acd552717b51faecf07f105750776bd"
CLOCK_WORKFLOW_PARENT_GIT = "eed0861e09a9a8491b5ccf9b26304cd7851800d5"
CLOCK_MAKE_EDITS = [
  {
    "old": "build-linux-time64-native:\n",
    "new": ".PHONY: test-linux-time64-ktime_order-source test-linux-time64-ktime_set-source test-linux-time64-ktime_add_safe-source test-linux-time64-ktime_delta-source test-linux-time64-clocksource_delta-source\n\ntest-linux-time64-ktime_order-source:\n\t$(call time64_alias_logged,ktime-order-source,tools/run_linux_ktime_leaf_checks.py --component ktime_order --output \"$(TIME64_NATIVE_WORK)/ktime-order-source\")\n\ntest-linux-time64-ktime_set-source:\n\t$(call time64_alias_logged,ktime-set-source,tools/run_linux_ktime_leaf_checks.py --component ktime_set --output \"$(TIME64_NATIVE_WORK)/ktime-set-source\")\n\ntest-linux-time64-ktime_add_safe-source:\n\t$(call time64_alias_logged,ktime-add-safe-source,tools/run_linux_ktime_leaf_checks.py --component ktime_add_safe --output \"$(TIME64_NATIVE_WORK)/ktime-add-safe-source\")\n\ntest-linux-time64-ktime_delta-source:\n\t$(call time64_alias_logged,ktime-delta-source,tools/run_linux_ktime_leaf_checks.py --component ktime_delta --output \"$(TIME64_NATIVE_WORK)/ktime-delta-source\")\n\ntest-linux-time64-clocksource_delta-source:\n\t$(call time64_alias_logged,clocksource-delta-source,tools/run_linux_ktime_leaf_checks.py --component clocksource_delta --output \"$(TIME64_NATIVE_WORK)/clocksource-delta-source\")\n\nbuild-linux-time64-native:\n"
  }
]
CLOCK_WORKFLOW_EDITS = [
  {
    "old": "      - 'tests/fixtures/linux_ktime_units_v1/**'\n",
    "new": "      - 'tests/fixtures/linux_ktime_units_v1/**'\n      - 'tests/fixtures/linux_ktime_order_native_integration/**'\n      - 'tests/fixtures/linux_ktime_three_leaf_native_integration/**'\n      - 'tests/fixtures/linux_ktime_delta_v1/**'\n      - 'tests/linux_reference/ktime_delta_locked/**'\n      - 'tests/linux_reference/ktime_add_safe_locked/**'\n      - 'src/linux_clocksource_*'\n      - 'compatibility/*clocksource*'\n      - 'tests/*clocksource*'\n      - 'tools/*clocksource*'\n      - 'docs/*clocksource*'\n      - 'tests/linux_reference/clocksource_delta_locked/**'\n      - 'tests/fixtures/linux_clocksource_delta_native_integration/**'\n",
    "count": 2
  },
  {
    "old": "component: [values, arithmetic, timeval, calendar, predicates, jiffies, ktime, ktime_scalars]",
    "new": "component: [values, arithmetic, timeval, calendar, predicates, jiffies, ktime, ktime_scalars, ktime_order, ktime_set, ktime_add_safe, ktime_delta, clocksource_delta]",
    "count": 1
  }
]
CLOCK_MAKE_CONTROL_EDIT = {
  "old": "    def test_scalar_make_workflow_and_raw_word_campaign(self):\n        make = (ROOT / \"tools/linux_time64_native.mk\").read_text()\n        workflow = (ROOT / \".github/workflows/native-linux-time64-values-v1.yml\").read_text()\n        for old, new in reversed(SCALARS_MAKE_EDITS):\n            self.assertEqual(make.count(new), 1)\n            make = make.replace(new, old, 1)\n        self.assertEqual(static.git_blob(make.encode()), \"c5c5f3a90d6e18905abdfccd8ae4c67d0076fe6d\")\n        for old, new in reversed(SCALARS_WORKFLOW_EDITS):\n            self.assertEqual(workflow.count(new), 1)\n            workflow = workflow.replace(new, old, 1)\n        self.assertEqual(static.git_blob(workflow.encode()), \"d9950eccb2456d8818b4cf59e5be1f260f5389f3\")\n        current_make = (ROOT / \"tools/linux_time64_native.mk\").read_text()\n        self.assertIn('test-linux-time64-ktime_scalars-source:', current_make)\n        self.assertIn('tools/run_linux_ktime_scalars_v1_checks.py --root \"$(CURDIR)\" --output ', current_make)\n        self.assertNotIn(\"-B tests/test_linux_ktime_scalars_v1.py\", current_make)\n        self.assertEqual(literal_assignment(self.native, \"CORPUS_MODULES\"),\n                         literal_assignment(restore_r8_native(self.native), \"CORPUS_MODULES\"))\n        self.assertEqual(complete_block(self.native, \"campaign_alignments\"),\n                         complete_block(restore_r8_native(self.native), \"campaign_alignments\"))\n        self.assertIn(\"else (0,)\", complete_block(self.native, \"campaign_alignments\"))\n        contract = json.loads((ROOT / SCALARS_ABI).read_bytes())\n        self.assertTrue(all(all(code == 1 for code in row[\"parameter_codes\"])\n                            and row[\"result_code\"] == 1 for row in contract[\"exports\"]))\n        current_workflow = (ROOT / \".github/workflows/native-linux-time64-values-v1.yml\").read_text()\n        patterns = [line.split(\"'\")[1] for line in current_workflow.splitlines()\n                    if line.strip().startswith(\"- '\") and len(line.split(\"'\")) == 3]\n        from fnmatch import fnmatchcase\n        for relative in SCALARS_SOURCE_PINS | SCALARS_ENTRY_PINS:\n            self.assertTrue(any(fnmatchcase(relative, pattern) for pattern in patterns), relative)\n        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])",
  "new": "    def test_scalar_make_workflow_and_raw_word_campaign(self):\n        make = (ROOT / \"tools/linux_time64_native.mk\").read_text()\n        workflow = (ROOT / \".github/workflows/native-linux-time64-values-v1.yml\").read_text()\n        make = restore_clock_ci_text(make, CLOCK_MAKE_EDITS, CLOCK_MAKE_PARENT_GIT)\n        workflow = restore_clock_ci_text(workflow, CLOCK_WORKFLOW_EDITS, CLOCK_WORKFLOW_PARENT_GIT)\n        for old, new in reversed(SCALARS_MAKE_EDITS):\n            self.assertEqual(make.count(new), 1)\n            make = make.replace(new, old, 1)\n        self.assertEqual(static.git_blob(make.encode()), \"c5c5f3a90d6e18905abdfccd8ae4c67d0076fe6d\")\n        for old, new in reversed(SCALARS_WORKFLOW_EDITS):\n            self.assertEqual(workflow.count(new), 1)\n            workflow = workflow.replace(new, old, 1)\n        self.assertEqual(static.git_blob(workflow.encode()), \"d9950eccb2456d8818b4cf59e5be1f260f5389f3\")\n        current_make = (ROOT / \"tools/linux_time64_native.mk\").read_text()\n        self.assertIn('test-linux-time64-ktime_scalars-source:', current_make)\n        self.assertIn('tools/run_linux_ktime_scalars_v1_checks.py --root \"$(CURDIR)\" --output ', current_make)\n        self.assertNotIn(\"-B tests/test_linux_ktime_scalars_v1.py\", current_make)\n        self.assertEqual(literal_assignment(self.native, \"CORPUS_MODULES\"),\n                         literal_assignment(restore_r8_native(self.native), \"CORPUS_MODULES\"))\n        self.assertEqual(complete_block(self.native, \"campaign_alignments\"),\n                         complete_block(restore_r8_native(self.native), \"campaign_alignments\"))\n        self.assertIn(\"else (0,)\", complete_block(self.native, \"campaign_alignments\"))\n        contract = json.loads((ROOT / SCALARS_ABI).read_bytes())\n        self.assertTrue(all(all(code == 1 for code in row[\"parameter_codes\"])\n                            and row[\"result_code\"] == 1 for row in contract[\"exports\"]))\n        current_workflow = (ROOT / \".github/workflows/native-linux-time64-values-v1.yml\").read_text()\n        patterns = [line.split(\"'\")[1] for line in current_workflow.splitlines()\n                    if line.strip().startswith(\"- '\") and len(line.split(\"'\")) == 3]\n        from fnmatch import fnmatchcase\n        for relative in SCALARS_SOURCE_PINS | SCALARS_ENTRY_PINS:\n            self.assertTrue(any(fnmatchcase(relative, pattern) for pattern in patterns), relative)\n        self.assertTrue(clock_ci_contract()[\"complete_native_recipes_unchanged\"])\n        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])"
}
CLOCK_SOURCE_PINS = {
  "compatibility/native-linux-clocksource-delta-v1-abi.json": {
    "bytes": 1958,
    "git_blob": "b5236dfdd598d39976c6779da83df2c9500edcc8",
    "mode": 420,
    "sha256": "84573af68ef30e0cec5a2a32e6cdbe562c8560554c152f68ebcb00a877922ac1"
  },
  "compatibility/native-linux-clocksource-delta-v1-linux-source-lock.json": {
    "bytes": 5296,
    "git_blob": "c9601754106462255eb62f87aa3526e45b4e1ca5",
    "mode": 420,
    "sha256": "9b750b830970bef7435ca2bbbf8b08d0bf157339e5fec87031f22692622fde33"
  },
  "docs/native-linux-clocksource-delta-v1.md": {
    "bytes": 2644,
    "git_blob": "e7299be4a364b72cb98db32b6665d7a237ee6732",
    "mode": 420,
    "sha256": "9b08bfa83aa6d833e689dfdd78541902d5d76051cbfdfbf09018e4b21bda1fdf"
  },
  "src/linux_clocksource_delta_v1.hepta": {
    "bytes": 546,
    "git_blob": "8d8d4ee7d3db4efe763b5f53ae9567dbccfdb3e7",
    "mode": 420,
    "sha256": "7ecf689a3ca07103c61ffcf28ec084d24f23cf8e78c908f5a279c04f64c2b83f"
  },
  "tests/linux_clocksource_delta_v1_cases.py": {
    "bytes": 1864,
    "git_blob": "2cbe7b5c86b66044911662cb73d16446f5126470",
    "mode": 420,
    "sha256": "32ce5a75e11dd10e60faaf203bcb97f9c263ecf9b9c22c11eccc80426f811f74"
  },
  "tests/linux_clocksource_delta_v1_reference.py": {
    "bytes": 1122,
    "git_blob": "d20a66b077da20b0ca88f1848b89494cf1679cb1",
    "mode": 420,
    "sha256": "eab108bd4b6373f16a4d92ddadf8a500faeacd3162cffd252bab83b55e73a07b"
  },
  "tests/linux_clocksource_delta_v1_text.py": {
    "bytes": 10576,
    "git_blob": "898281b8e0fa1b658c305a270a4d57895ebd4b12",
    "mode": 420,
    "sha256": "f220c5fa5038b0608c516ea14549bebf284ffcc69775be6c7fdcb13835a8266e"
  },
  "tests/linux_reference/clocksource_delta_locked/kernel/time/timekeeping_internal.h": {
    "bytes": 1579,
    "git_blob": "6d719b8e5ea2d5516948ddb1ac3bba291b50b8ba",
    "mode": 420,
    "sha256": "191768f481fb5bbf1ca6e146332e8fdd80df3a0fa0d7185b8f370d4b23b50b83"
  },
  "tests/test_linux_clocksource_delta_v1.py": {
    "bytes": 14819,
    "git_blob": "6366bc3b5b280bf5e2ceecf72bb97b033250a7ca",
    "mode": 420,
    "sha256": "da53dc5f953b7675456ceed495362dd7184ee49007aff0b98b1e10152ebcbbe8"
  },
  "tools/author_linux_clocksource_delta_v1.py": {
    "bytes": 14136,
    "git_blob": "17eb8b57517789bab0993a4ead7550fa499fde48",
    "mode": 420,
    "sha256": "570ac1de2b491bd34b5c244a935237ad1eb1a095f2b0dbf889e7d2e823cb478e"
  },
  "tests/linux_clocksource_delta_native_cases.py": {
    "bytes": 500,
    "git_blob": "a91f0741b17d903638decd26a51b66f8187134ee",
    "mode": 420,
    "sha256": "e48a77c687fba36cd7c8adca02f02232fd04d5cbad12f95480c6a42ffd0f015f"
  }
}
CLOCK_LAUNCHER = "tests/fixtures/linux_clocksource_cyc2ns_native_integration/run_linux_ktime_leaf_checks.clockdelta.py.txt"
CLOCK_LAUNCHER_PIN = {
  "bytes": 48088,
  "git_blob": "baf569e575161952e38e735730232a0d6ce7fa91",
  "mode": 420,
  "sha256": "33a12100b4c9c983b85b076f7f28275d7f852488452282e253158a7fe92d3f16"
}
CLOCK_LAUNCHER_COMPONENTS = {
  "ktime_order": {
    "tests": [
      [
        "tests/test_linux_ktime_order_v1_models.py",
        "KtimeOrderTests",
        19
      ]
    ],
    "expected_vectors": 8475,
    "text_module": "linux_ktime_order_v1_text",
    "evidence_env": "",
    "evidence_kind": "EVIDENCE",
    "input_paths": [
      "compatibility/hia-link-disjoint-toolchain-lock.json",
      "compatibility/native-linux-jiffies64-v1-abi.json",
      "compatibility/native-linux-ktime-order-v1-abi.json",
      "compatibility/native-linux-ktime-order-v1-linux-source-lock.json",
      "docs/native-linux-ktime-order-v1.md",
      "src/linux_ktime_order_v1.hepta",
      "src/linux_time64_values_v1.hepta",
      "tests/linux_ktime_order_v1_cases.py",
      "tests/linux_ktime_order_v1_reference.py",
      "tests/linux_ktime_order_v1_text.py",
      "tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h",
      "tests/linux_reference/ktime_units_locked/include/linux/ktime.h",
      "tests/linux_reference/ktime_units_locked/include/linux/types.h",
      "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h",
      "tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h",
      "tests/test_linux_ktime_order_v1_models.py",
      "tools/author_linux_ktime_order_v1.py"
    ],
    "expected_tests": 19
  },
  "ktime_set": {
    "tests": [
      [
        "tests/test_linux_ktime_set_v1.py",
        "KtimeSetTests",
        14
      ]
    ],
    "expected_vectors": 9498,
    "text_module": "linux_ktime_set_v1_text",
    "evidence_env": "",
    "evidence_kind": "EVIDENCE",
    "input_paths": [
      "compatibility/hia-link-disjoint-toolchain-lock.json",
      "compatibility/native-linux-ktime-set-v1-abi.json",
      "compatibility/native-linux-ktime-set-v1-linux-source-lock.json",
      "docs/native-linux-ktime-set-v1.md",
      "src/linux_ktime_order_v1.hepta",
      "src/linux_ktime_set_v1.hepta",
      "tests/fixtures/linux_ktime_units_v1/generate_hia_selfhost.py.txt",
      "tests/fixtures/linux_ktime_units_v1/hia_selfhost_signed.py.txt",
      "tests/linux_ktime_set_v1_cases.py",
      "tests/linux_ktime_set_v1_reference.py",
      "tests/linux_ktime_set_v1_text.py",
      "tests/linux_reference/ktime_delta_locked/Documentation/atomic_t.txt",
      "tests/linux_reference/ktime_delta_locked/Makefile",
      "tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h",
      "tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h",
      "tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h",
      "tests/linux_reference/ktime_units_locked/include/linux/ktime.h",
      "tests/linux_reference/ktime_units_locked/include/linux/types.h",
      "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h",
      "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h",
      "tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h",
      "tests/linux_reference/ktime_units_locked/include/vdso/time64.h",
      "tests/linux_reference/time64_locked/include/linux/time64.h",
      "tests/test_linux_ktime_set_v1.py",
      "tools/author_linux_ktime_set_v1.py"
    ],
    "expected_tests": 14
  },
  "ktime_add_safe": {
    "tests": [
      [
        "tests/test_linux_ktime_add_safe_v1.py",
        "KtimeAddSafeTests",
        14
      ]
    ],
    "expected_vectors": 12033,
    "text_module": "linux_ktime_add_safe_v1_text",
    "evidence_env": "HEPTA_KTIME_ADD_SAFE_EVIDENCE",
    "evidence_kind": "EVIDENCE",
    "input_paths": [
      "compatibility/hia-link-disjoint-toolchain-lock.json",
      "compatibility/native-linux-ktime-add-safe-v1-abi.json",
      "compatibility/native-linux-ktime-add-safe-v1-linux-source-lock.json",
      "docs/native-linux-ktime-add-safe-v1.md",
      "src/linux_ktime_add_safe_v1.hepta",
      "src/linux_ktime_order_v1.hepta",
      "tests/fixtures/linux_ktime_units_v1/generate_hia_selfhost.py.txt",
      "tests/fixtures/linux_ktime_units_v1/hia_selfhost_signed.py.txt",
      "tests/linux_ktime_add_safe_v1_cases.py",
      "tests/linux_ktime_add_safe_v1_reference.py",
      "tests/linux_ktime_add_safe_v1_text.py",
      "tests/linux_reference/ktime_add_safe_locked/kernel/time/hrtimer.c",
      "tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h",
      "tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h",
      "tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h",
      "tests/linux_reference/ktime_units_locked/include/linux/ktime.h",
      "tests/linux_reference/ktime_units_locked/include/linux/types.h",
      "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h",
      "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h",
      "tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h",
      "tests/linux_reference/ktime_units_locked/include/vdso/time64.h",
      "tests/linux_reference/time64_locked/include/linux/time64.h",
      "tests/test_linux_ktime_add_safe_v1.py",
      "tools/author_linux_ktime_add_safe_v1.py"
    ],
    "expected_tests": 14
  },
  "ktime_delta": {
    "tests": [
      [
        "tests/test_author_linux_ktime_delta_v1.py",
        "DeltaSource",
        12
      ],
      [
        "tests/test_linux_ktime_delta_v1_models.py",
        "DeltaModels",
        14
      ]
    ],
    "expected_vectors": 3314,
    "text_module": "",
    "evidence_env": "",
    "evidence_kind": "delta_globals",
    "input_paths": [
      "compatibility/hia-link-disjoint-toolchain-lock.json",
      "compatibility/native-linux-ktime-delta-v1-abi.json",
      "compatibility/native-linux-ktime-delta-v1-linux-source-lock.json",
      "compatibility/native-linux-ktime-units-v1-abi.json",
      "docs/native-linux-ktime-delta-v1.md",
      "src/linux_ktime_delta_v1.hepta",
      "src/linux_ktime_units_v1.hepta",
      "tests/fixtures/linux_ktime_delta_v1/generate_hia_selfhost.py.txt",
      "tests/fixtures/linux_ktime_delta_v1/hia_selfhost_signed.py.txt",
      "tests/fixtures/linux_ktime_delta_v1/units_interpreter.py.txt",
      "tests/linux_ktime_delta_v1_cases.py",
      "tests/linux_ktime_delta_v1_interpreter.py",
      "tests/linux_ktime_delta_v1_reference.py",
      "tests/linux_reference/ktime_delta_locked/Documentation/atomic_t.txt",
      "tests/linux_reference/ktime_delta_locked/Documentation/core-api/wrappers/atomic_t.rst",
      "tests/linux_reference/ktime_delta_locked/Makefile",
      "tests/linux_reference/ktime_delta_locked/arch/x86/include/uapi/asm/bitsperlong.h",
      "tests/linux_reference/ktime_delta_locked/include/asm-generic/bitsperlong.h",
      "tests/linux_reference/ktime_delta_locked/include/asm-generic/int-ll64.h",
      "tests/linux_reference/ktime_delta_locked/include/linux/ktime.h",
      "tests/linux_reference/ktime_delta_locked/include/linux/types.h",
      "tests/linux_reference/ktime_delta_locked/include/uapi/asm-generic/bitsperlong.h",
      "tests/linux_reference/ktime_delta_locked/include/uapi/asm-generic/int-ll64.h",
      "tests/linux_reference/ktime_delta_locked/include/uapi/linux/types.h",
      "tests/linux_reference/ktime_delta_locked/include/vdso/time64.h",
      "tests/test_author_linux_ktime_delta_v1.py",
      "tests/test_linux_ktime_delta_v1_models.py",
      "tools/author_linux_ktime_delta_v1.py"
    ],
    "expected_tests": 26
  },
  "clocksource_delta": {
    "tests": [
      [
        "tests/test_linux_clocksource_delta_v1.py",
        "ClocksourceDeltaTests",
        9
      ]
    ],
    "expected_vectors": 19900,
    "text_module": "linux_clocksource_delta_v1_text",
    "evidence_env": "",
    "evidence_kind": "EVIDENCE",
    "input_paths": [
      "compatibility/hia-link-disjoint-toolchain-lock.json",
      "compatibility/native-linux-clocksource-delta-v1-abi.json",
      "compatibility/native-linux-clocksource-delta-v1-linux-source-lock.json",
      "docs/native-linux-clocksource-delta-v1.md",
      "src/linux_clocksource_delta_v1.hepta",
      "src/linux_ktime_order_v1.hepta",
      "tests/fixtures/linux_ktime_units_v1/generate_hia_selfhost.py.txt",
      "tests/fixtures/linux_ktime_units_v1/hia_selfhost_signed.py.txt",
      "tests/linux_clocksource_delta_v1_cases.py",
      "tests/linux_clocksource_delta_v1_reference.py",
      "tests/linux_clocksource_delta_v1_text.py",
      "tests/linux_reference/clocksource_delta_locked/kernel/time/timekeeping_internal.h",
      "tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h",
      "tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h",
      "tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h",
      "tests/linux_reference/ktime_units_locked/include/linux/types.h",
      "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h",
      "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h",
      "tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h",
      "tests/test_linux_clocksource_delta_v1.py",
      "tools/author_linux_clocksource_delta_v1.py"
    ],
    "expected_tests": 9
  }
}
CLOCK_LAUNCHER_PINS = {
  "compatibility/hia-link-disjoint-toolchain-lock.json": {
    "bytes": 4436,
    "mode": 420,
    "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04",
    "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f"
  },
  "compatibility/native-linux-jiffies64-v1-abi.json": {
    "bytes": 8537,
    "mode": 420,
    "sha256": "9ac3d9eb75358a5a9ef97c400f912e1d57f0953d23a1ee7611fdb927f08efe0c",
    "git_blob": "e74305e0da57fde8f6985e6f80996251d2d85c68"
  },
  "compatibility/native-linux-ktime-order-v1-abi.json": {
    "bytes": 5078,
    "mode": 420,
    "sha256": "3be4b1315f3acdcd9bb9d19f2fff206c11e576c1dc1d7ce5cce03dc9d36186e8",
    "git_blob": "327b01bd195d4e446e854519caeed5394ee3a0f4"
  },
  "compatibility/native-linux-ktime-order-v1-linux-source-lock.json": {
    "bytes": 4592,
    "mode": 420,
    "sha256": "8c1bf201044020303973b890cff38c7f49ffc225c4152da9a6c9a4ee0f8ef1d1",
    "git_blob": "d458c19067be5885d77e7ead58beae2fdc7f4793"
  },
  "docs/native-linux-ktime-order-v1.md": {
    "bytes": 7119,
    "mode": 420,
    "sha256": "0e2c861b8007c0a7d942eb07166673cfa72c974ee256716809fb4d56d573c536",
    "git_blob": "dc5923f9112cf11d1db98c829ea50e52bca86bb2"
  },
  "src/linux_ktime_order_v1.hepta": {
    "bytes": 1589,
    "mode": 420,
    "sha256": "dd79981d3932688d9b459a699bbdd5470b4e36e4c980f0a947d972c5a113e5ce",
    "git_blob": "75c9d406932ce08f9b860eca087eb98d181d1707"
  },
  "src/linux_time64_values_v1.hepta": {
    "bytes": 19589,
    "mode": 420,
    "sha256": "5c774fd235bb253655835e7237235f3e8dc3f885b59708d52edfcb4fd84982f1",
    "git_blob": "e47232fcc904c97aa5c8feffaf68f7e855a2cfc0"
  },
  "tests/linux_ktime_order_v1_cases.py": {
    "bytes": 3254,
    "mode": 420,
    "sha256": "3f22a68985981a8606910db617af8e4bd2156f62cd72d5315ea51f1a0dc8425c",
    "git_blob": "0e111c071d65ee6df8a0d1e4b19fc0ea2ba42374"
  },
  "tests/linux_ktime_order_v1_reference.py": {
    "bytes": 1701,
    "mode": 420,
    "sha256": "89a0cfbb296b85d14cd462cd147e55fbc3a2729e2081aaa1f64d95101edebf95",
    "git_blob": "cca16992976d79fc277cb335b28f927390863e7b"
  },
  "tests/linux_ktime_order_v1_text.py": {
    "bytes": 10415,
    "mode": 420,
    "sha256": "7a2493c084239f2efbee2ddce5a204fa4008d2bed76b7e30310a1ea0591f8403",
    "git_blob": "b3a2966ff488aa31e6b71286f534ff658a8d62ee"
  },
  "tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h": {
    "bytes": 863,
    "mode": 420,
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a",
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807"
  },
  "tests/linux_reference/ktime_units_locked/include/linux/ktime.h": {
    "bytes": 5542,
    "mode": 420,
    "sha256": "760577ab19ee8552aeb822ae1a1114b0caa3b5e6e821063eb52b1fc4f2d6816a",
    "git_blob": "f247e564602fcc0614d8f1cf08e340dfa280c381"
  },
  "tests/linux_reference/ktime_units_locked/include/linux/types.h": {
    "bytes": 7039,
    "mode": 420,
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6",
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2"
  },
  "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h": {
    "bytes": 879,
    "mode": 420,
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc",
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232"
  },
  "tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h": {
    "bytes": 2035,
    "mode": 420,
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd",
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797"
  },
  "tests/test_linux_ktime_order_v1_models.py": {
    "bytes": 16800,
    "mode": 420,
    "sha256": "4a871fe6ba01fbe26a8bd06b45a749cd90884c369f3d3fd1e192cfafa54b8828",
    "git_blob": "3a67c6fb2875b6b08a6dd8ef9ebbec339f519068"
  },
  "tools/author_linux_ktime_order_v1.py": {
    "bytes": 16489,
    "mode": 420,
    "sha256": "89fa315d31c89f45d4fc424558464c38c292423afc943cc5c6c35b4ca6b3c7a4",
    "git_blob": "fb1bd8dc157ab1cdc1145e2fa9775ed735787060"
  },
  "compatibility/native-linux-ktime-set-v1-abi.json": {
    "bytes": 1981,
    "mode": 420,
    "sha256": "30c4f7be43bd93604a59b25cb3bde00af7680b60d40f56a7e75e465bdf44ec96",
    "git_blob": "e8d424ab770064e6b2fc53418294469375e52a68"
  },
  "compatibility/native-linux-ktime-set-v1-linux-source-lock.json": {
    "bytes": 8685,
    "mode": 420,
    "sha256": "f136a71f9b7150170832ac7f6d318cb6a343b031d6c4b4953f4e04a4d6073b2c",
    "git_blob": "1fcea1a714d3d8570c1072dd96b2dc4f5d9263c1"
  },
  "docs/native-linux-ktime-set-v1.md": {
    "bytes": 2849,
    "mode": 420,
    "sha256": "daccfe54f68e861fab294a7e21d8f08cd5cb374dd2c4cfaa6715038c63d669d8",
    "git_blob": "d79527697f3b5fed085db890309e7ab4bca096d8"
  },
  "src/linux_ktime_set_v1.hepta": {
    "bytes": 783,
    "mode": 420,
    "sha256": "a92c713d265e1d10cfbbf9a3f99e00b7bbbf2eb1aeb21984836c44acfd825d2e",
    "git_blob": "7a8d29052afeaf15b689fadb4c88492e9b14e909"
  },
  "tests/fixtures/linux_ktime_units_v1/generate_hia_selfhost.py.txt": {
    "bytes": 86483,
    "mode": 420,
    "sha256": "3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0",
    "git_blob": "5a509c2592420c6fcb869be2dc41da2e1630a419"
  },
  "tests/fixtures/linux_ktime_units_v1/hia_selfhost_signed.py.txt": {
    "bytes": 3642,
    "mode": 420,
    "sha256": "eb3140aed200e975f613b68b9e4d386dd3a8343596439dfa747646e93c40b555",
    "git_blob": "d831a704c6e21eb9d2bcf145d18a229c53916b5d"
  },
  "tests/linux_ktime_set_v1_cases.py": {
    "bytes": 1888,
    "mode": 420,
    "sha256": "b3d27e169eba64f328a7317614bd8a65ca5e1639d154dda2eac54dfc02ede39d",
    "git_blob": "18ecc46f1d93d895ba77cd945788a4ecfbabb136"
  },
  "tests/linux_ktime_set_v1_reference.py": {
    "bytes": 958,
    "mode": 420,
    "sha256": "7ce0a5bc12e841a68cb168744ef74a6059175f70b9e9908f393ee38402bb654c",
    "git_blob": "e4f0e46cf1c2e41f0fa3373c2307d1f578e851a3"
  },
  "tests/linux_ktime_set_v1_text.py": {
    "bytes": 10458,
    "mode": 420,
    "sha256": "90ade3e48d5f3775c3b70b398daf9fad7fa62d6c93f88ac5fbf1c716bd0ddc95",
    "git_blob": "2a907e45adbe54dc8f18d6edd48cb3c3694c739c"
  },
  "tests/linux_reference/ktime_delta_locked/Documentation/atomic_t.txt": {
    "bytes": 10220,
    "mode": 420,
    "sha256": "717673f723f57ea07ca03d919e2a21e8fc2ce8c8808d3a1c6a9c36ae79885fe0",
    "git_blob": "bee3b1bca9a7b46bcf9911f036c3280e77b4405a"
  },
  "tests/linux_reference/ktime_delta_locked/Makefile": {
    "bytes": 81061,
    "mode": 420,
    "sha256": "a22fc6cb004a4379d2675514a9b90d3a13798d1d9284690ca80253b54c4a8d77",
    "git_blob": "05c5b682ad50889915dcd3dd242e9eb00ae5d4a8"
  },
  "tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h": {
    "bytes": 321,
    "mode": 420,
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43",
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6"
  },
  "tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h": {
    "bytes": 1466,
    "mode": 420,
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b",
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0"
  },
  "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h": {
    "bytes": 1107,
    "mode": 420,
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6",
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11"
  },
  "tests/linux_reference/ktime_units_locked/include/vdso/time64.h": {
    "bytes": 426,
    "mode": 420,
    "sha256": "7bea2fb74771207f25d0d7659867388c65b74479e0aa7903c4ad0c7e8fac5834",
    "git_blob": "b40cfa2aa33c8dea1aa431cdf7af97ab45b7f9fb"
  },
  "tests/linux_reference/time64_locked/include/linux/time64.h": {
    "bytes": 4793,
    "mode": 420,
    "sha256": "4cc08243de589f85df68411aa998af561e77fb7c3ed024dfc2ed7738606ce1b1",
    "git_blob": "9934331c7b86b7fb981c7aec0494ac2f5e72977e"
  },
  "tests/test_linux_ktime_set_v1.py": {
    "bytes": 15711,
    "mode": 420,
    "sha256": "418b0aea1cce30ea2ef613da7ef487c2fc0aaf4787fede804b17612c2f143fc7",
    "git_blob": "2bee0808394e004c25486ea62ac59f9a2cf6a162"
  },
  "tools/author_linux_ktime_set_v1.py": {
    "bytes": 17333,
    "mode": 420,
    "sha256": "1129dc062be42f3db083ddd5c8d9fd437a3a5d765e663e3c3bf939f9b6dcd03f",
    "git_blob": "a85546e2cf12bb09ae96f5358ccdece414d94fb8"
  },
  "compatibility/native-linux-ktime-add-safe-v1-abi.json": {
    "bytes": 1823,
    "mode": 420,
    "sha256": "dd42312729fb78557c8a03dc646c9039bf31c04c1c2d902770e3021701342110",
    "git_blob": "fd382934400a01c92e82bd1309508b84a5634396"
  },
  "compatibility/native-linux-ktime-add-safe-v1-linux-source-lock.json": {
    "bytes": 8256,
    "mode": 420,
    "sha256": "4ef6fe7ba245cd8ab38f1f6eae49462c89478005ca697e0181f518f0dbe10097",
    "git_blob": "df82d3a449b766c06291ef2b9ec5e224c851d4ec"
  },
  "docs/native-linux-ktime-add-safe-v1.md": {
    "bytes": 6259,
    "mode": 420,
    "sha256": "c8314cc64125ede64a8f8051c28382460c5cbe4ef6f2d71bff08d1483574df02",
    "git_blob": "7fc095084ae6fba563aac9f1a663545a5151356b"
  },
  "src/linux_ktime_add_safe_v1.hepta": {
    "bytes": 1188,
    "mode": 420,
    "sha256": "e00c810fb366814c6f401cfbaece8d8b17390704a6defe66f98b6244e27650d0",
    "git_blob": "4e53a2202828dd3503eb8a18dbed42c368c47b97"
  },
  "tests/linux_ktime_add_safe_v1_cases.py": {
    "bytes": 1776,
    "mode": 420,
    "sha256": "f8fa680b81783265c6c3b62b84f84949c73734d0b916d798fca6c727304ddbfe",
    "git_blob": "4dfc94c5747061dc3f2d9005372f56a77128d77d"
  },
  "tests/linux_ktime_add_safe_v1_reference.py": {
    "bytes": 899,
    "mode": 420,
    "sha256": "a169726d4f9b5193bab5d968fb0cf05a9cc56f488128007e9755b0e13d8d6494",
    "git_blob": "2fb4906dff979ba8cebe16ced915663837af124b"
  },
  "tests/linux_ktime_add_safe_v1_text.py": {
    "bytes": 10319,
    "mode": 420,
    "sha256": "696abcbfc48dff698244c8d74a119d442d057020473326d019149cbbe81f9c0d",
    "git_blob": "946c2b7b371eeb6470b4ac9e96a7c67602f87718"
  },
  "tests/linux_reference/ktime_add_safe_locked/kernel/time/hrtimer.c": {
    "bytes": 79019,
    "mode": 420,
    "sha256": "c0d90e9ca887aade1f4173b8a1ba0f24464bcc458cc18472bd6652bd60c93991",
    "git_blob": "cbf1693c86b3873f6ac5ed04bae7edccee485f88"
  },
  "tests/test_linux_ktime_add_safe_v1.py": {
    "bytes": 16283,
    "mode": 420,
    "sha256": "3293db2044729044df17309296d6e312e7ca35c1d31ce70cd4a2beab703d0709",
    "git_blob": "a100cbaa630b8983688491def3785d2188cb734f"
  },
  "tools/author_linux_ktime_add_safe_v1.py": {
    "bytes": 17133,
    "mode": 420,
    "sha256": "ce3c8fb2010e54c6d79f45c109e1c0ae6ed04b9a4fd5d9691f03d7251e1d90b2",
    "git_blob": "b357d7a79a4e66dff6cf2718a0490c4df2909e8d"
  },
  "compatibility/native-linux-ktime-delta-v1-abi.json": {
    "bytes": 7113,
    "mode": 420,
    "sha256": "1fe140a81a2c792ef9b89daf91f0fb73bbfa3dd7966c5524817356c99667b6eb",
    "git_blob": "b39dca8faf6a7acbc44ae188673929118eaf7a05"
  },
  "compatibility/native-linux-ktime-delta-v1-linux-source-lock.json": {
    "bytes": 6780,
    "mode": 420,
    "sha256": "0f8391ab88c0e3d9c388f5784ad4835af556634b1946c684bc95b67df7068ad3",
    "git_blob": "1ba54abcc85a8e65393874f027d2ff1754bfb0b1"
  },
  "compatibility/native-linux-ktime-units-v1-abi.json": {
    "bytes": 5845,
    "mode": 420,
    "sha256": "98865ba52eb5dabfde8b2ec0251a0907b95cab3760ffffec03caeb8262e3c312",
    "git_blob": "cb580b9b44493a3af2bf58a7c5441c7169070ab3"
  },
  "docs/native-linux-ktime-delta-v1.md": {
    "bytes": 7844,
    "mode": 420,
    "sha256": "870a42c210c76f267ecc9e97170b651ac9481349eed893ca5b44bc6622e84421",
    "git_blob": "a4a91aa5a8ff02ca1bb756c5a72a84c334c3fe24"
  },
  "src/linux_ktime_delta_v1.hepta": {
    "bytes": 5776,
    "mode": 420,
    "sha256": "0d1cb950649d913f66f0aecfdb9a20c143842ea7ae7010e42ab4f8c25fc8ce2e",
    "git_blob": "768d887f966b3dae1214a7a60f8858dee6251fa5"
  },
  "src/linux_ktime_units_v1.hepta": {
    "bytes": 5278,
    "mode": 420,
    "sha256": "79a65870741481189201a10d1cf5eac1d43d267ff88f1868353e16831648f36d",
    "git_blob": "6596b3f8b21e83a563569c7aa0aee4a995cccbdd"
  },
  "tests/fixtures/linux_ktime_delta_v1/generate_hia_selfhost.py.txt": {
    "bytes": 86483,
    "mode": 420,
    "sha256": "3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0",
    "git_blob": "5a509c2592420c6fcb869be2dc41da2e1630a419"
  },
  "tests/fixtures/linux_ktime_delta_v1/hia_selfhost_signed.py.txt": {
    "bytes": 3642,
    "mode": 420,
    "sha256": "eb3140aed200e975f613b68b9e4d386dd3a8343596439dfa747646e93c40b555",
    "git_blob": "d831a704c6e21eb9d2bcf145d18a229c53916b5d"
  },
  "tests/fixtures/linux_ktime_delta_v1/units_interpreter.py.txt": {
    "bytes": 12525,
    "mode": 420,
    "sha256": "ebeb0a0ce499d858d5c704e6bd4bd98a19ecb8d39e8d852a02ff292284a6b1e8",
    "git_blob": "2ad646632fb785ad0b105103596a2380d41f731d"
  },
  "tests/linux_ktime_delta_v1_cases.py": {
    "bytes": 4413,
    "mode": 420,
    "sha256": "4393f3a311ad8636ec5ac26721eae6d424a59f20cad3569182d942c795387e68",
    "git_blob": "4c7289de026ebef8925742426fb70cf6985dae50"
  },
  "tests/linux_ktime_delta_v1_interpreter.py": {
    "bytes": 12586,
    "mode": 420,
    "sha256": "f4054514b03f75e3c4f22bf7fe4af408c497e71b3ab7456c469520efa9a46b70",
    "git_blob": "188b17d901bb1f500d3da285d8ce9e8b28b9d9c4"
  },
  "tests/linux_ktime_delta_v1_reference.py": {
    "bytes": 2471,
    "mode": 420,
    "sha256": "625bf0567ac65fc93a25070fda19bc772a9693e519561c185ce547381d399327",
    "git_blob": "4f64f17e8735e67b4b186a68d943412add5742f7"
  },
  "tests/linux_reference/ktime_delta_locked/Documentation/core-api/wrappers/atomic_t.rst": {
    "bytes": 321,
    "mode": 420,
    "sha256": "80a32b6b052d30b3ae87b500275e2f5b8b3243ee5e91cea9ad5909b21bdd7b10",
    "git_blob": "ed109a964c778914d0b1641d201f65cb6e94ea8c"
  },
  "tests/linux_reference/ktime_delta_locked/arch/x86/include/uapi/asm/bitsperlong.h": {
    "bytes": 321,
    "mode": 420,
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43",
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6"
  },
  "tests/linux_reference/ktime_delta_locked/include/asm-generic/bitsperlong.h": {
    "bytes": 1466,
    "mode": 420,
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b",
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0"
  },
  "tests/linux_reference/ktime_delta_locked/include/asm-generic/int-ll64.h": {
    "bytes": 863,
    "mode": 420,
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a",
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807"
  },
  "tests/linux_reference/ktime_delta_locked/include/linux/ktime.h": {
    "bytes": 5542,
    "mode": 420,
    "sha256": "760577ab19ee8552aeb822ae1a1114b0caa3b5e6e821063eb52b1fc4f2d6816a",
    "git_blob": "f247e564602fcc0614d8f1cf08e340dfa280c381"
  },
  "tests/linux_reference/ktime_delta_locked/include/linux/types.h": {
    "bytes": 7039,
    "mode": 420,
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6",
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2"
  },
  "tests/linux_reference/ktime_delta_locked/include/uapi/asm-generic/bitsperlong.h": {
    "bytes": 1107,
    "mode": 420,
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6",
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11"
  },
  "tests/linux_reference/ktime_delta_locked/include/uapi/asm-generic/int-ll64.h": {
    "bytes": 879,
    "mode": 420,
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc",
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232"
  },
  "tests/linux_reference/ktime_delta_locked/include/uapi/linux/types.h": {
    "bytes": 2035,
    "mode": 420,
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd",
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797"
  },
  "tests/linux_reference/ktime_delta_locked/include/vdso/time64.h": {
    "bytes": 426,
    "mode": 420,
    "sha256": "7bea2fb74771207f25d0d7659867388c65b74479e0aa7903c4ad0c7e8fac5834",
    "git_blob": "b40cfa2aa33c8dea1aa431cdf7af97ab45b7f9fb"
  },
  "tests/test_author_linux_ktime_delta_v1.py": {
    "bytes": 11257,
    "mode": 420,
    "sha256": "946cf67e9e75be732dd5445007dc66a74569f58e64d28ac591252f820514dea7",
    "git_blob": "83e5ce5724208c5133cf64613c26c3668d8ec421"
  },
  "tests/test_linux_ktime_delta_v1_models.py": {
    "bytes": 13936,
    "mode": 420,
    "sha256": "79bd23bef1f07b5435524c4ffb76a802ee4019de70f3225fc70b08b36a37f1ae",
    "git_blob": "81bc3b183beb4f9415204b99de3c12d4aabde9a6"
  },
  "tools/author_linux_ktime_delta_v1.py": {
    "bytes": 21993,
    "mode": 420,
    "sha256": "bf6fe9c7bf76ad218166429bbb2e3915eea8c4640c644b4d1e3bfc743ac8fd61",
    "git_blob": "bb1bdf010bfb6262e264d1151ebc51114c3262a7"
  },
  "compatibility/native-linux-clocksource-delta-v1-abi.json": {
    "bytes": 1958,
    "mode": 420,
    "sha256": "84573af68ef30e0cec5a2a32e6cdbe562c8560554c152f68ebcb00a877922ac1",
    "git_blob": "b5236dfdd598d39976c6779da83df2c9500edcc8"
  },
  "compatibility/native-linux-clocksource-delta-v1-linux-source-lock.json": {
    "bytes": 5296,
    "mode": 420,
    "sha256": "9b750b830970bef7435ca2bbbf8b08d0bf157339e5fec87031f22692622fde33",
    "git_blob": "c9601754106462255eb62f87aa3526e45b4e1ca5"
  },
  "docs/native-linux-clocksource-delta-v1.md": {
    "bytes": 2644,
    "mode": 420,
    "sha256": "9b08bfa83aa6d833e689dfdd78541902d5d76051cbfdfbf09018e4b21bda1fdf",
    "git_blob": "e7299be4a364b72cb98db32b6665d7a237ee6732"
  },
  "src/linux_clocksource_delta_v1.hepta": {
    "bytes": 546,
    "mode": 420,
    "sha256": "7ecf689a3ca07103c61ffcf28ec084d24f23cf8e78c908f5a279c04f64c2b83f",
    "git_blob": "8d8d4ee7d3db4efe763b5f53ae9567dbccfdb3e7"
  },
  "tests/linux_clocksource_delta_v1_cases.py": {
    "bytes": 1864,
    "mode": 420,
    "sha256": "32ce5a75e11dd10e60faaf203bcb97f9c263ecf9b9c22c11eccc80426f811f74",
    "git_blob": "2cbe7b5c86b66044911662cb73d16446f5126470"
  },
  "tests/linux_clocksource_delta_v1_reference.py": {
    "bytes": 1122,
    "mode": 420,
    "sha256": "eab108bd4b6373f16a4d92ddadf8a500faeacd3162cffd252bab83b55e73a07b",
    "git_blob": "d20a66b077da20b0ca88f1848b89494cf1679cb1"
  },
  "tests/linux_clocksource_delta_v1_text.py": {
    "bytes": 10576,
    "mode": 420,
    "sha256": "f220c5fa5038b0608c516ea14549bebf284ffcc69775be6c7fdcb13835a8266e",
    "git_blob": "898281b8e0fa1b658c305a270a4d57895ebd4b12"
  },
  "tests/linux_reference/clocksource_delta_locked/kernel/time/timekeeping_internal.h": {
    "bytes": 1579,
    "mode": 420,
    "sha256": "191768f481fb5bbf1ca6e146332e8fdd80df3a0fa0d7185b8f370d4b23b50b83",
    "git_blob": "6d719b8e5ea2d5516948ddb1ac3bba291b50b8ba"
  },
  "tests/test_linux_clocksource_delta_v1.py": {
    "bytes": 14819,
    "mode": 420,
    "sha256": "da53dc5f953b7675456ceed495362dd7184ee49007aff0b98b1e10152ebcbbe8",
    "git_blob": "6366bc3b5b280bf5e2ceecf72bb97b033250a7ca"
  },
  "tools/author_linux_clocksource_delta_v1.py": {
    "bytes": 14136,
    "mode": 420,
    "sha256": "570ac1de2b491bd34b5c244a935237ad1eb1a095f2b0dbf889e7d2e823cb478e",
    "git_blob": "17eb8b57517789bab0993a4ead7550fa499fde48"
  }
}
CLOCK_COMPONENTS = ("ktime_order", "ktime_set", "ktime_add_safe", "ktime_delta", "clocksource_delta")
CLOCK_NEW_FILTERS = [
  "tests/fixtures/linux_ktime_order_native_integration/**",
  "tests/fixtures/linux_ktime_three_leaf_native_integration/**",
  "tests/fixtures/linux_ktime_delta_v1/**",
  "tests/linux_reference/ktime_delta_locked/**",
  "tests/linux_reference/ktime_add_safe_locked/**",
  "src/linux_clocksource_*",
  "compatibility/*clocksource*",
  "tests/*clocksource*",
  "tools/*clocksource*",
  "docs/*clocksource*",
  "tests/linux_reference/clocksource_delta_locked/**",
  "tests/fixtures/linux_clocksource_delta_native_integration/**"
]
CLOCK_CONTROL_PARENT = {
  "path": "tests/fixtures/linux_clocksource_delta_native_integration/test_linux_time64_native_static.three-leaf.py.txt",
  "bytes": 181745,
  "git_blob": "b2e316b8fe1bd768a15b6df843f98e6e7c720e19",
  "mode": 420,
  "sha256": "99891fb467247b551d5dfce42ca4def63e10c809d2ff52509f6317e817d835ef"
}
CLOCK_DOC = "docs/native-linux-clocksource-delta-integration.md"
CLOCK_EXPORT = "native_linux_clocksource_delta_v1"

def restore_clock_ci_text(source, edits, wanted):
    # Historical assertions explicitly normalize only exact cyc2ns/current parents.
    if edits is CLOCK_NATIVE_EDITS:
        source = restore_cyc_native(source)
    elif edits is CLOCK_MAKE_EDITS:
        source = restore_cyc_text(source, CYC_MAKE_EDITS, CYC_MAKE_GIT, CYC_MAKE_PARENT_GIT)
    elif edits is CLOCK_WORKFLOW_EDITS:
        source = restore_cyc_text(source, CYC_WORKFLOW_EDITS, CYC_WORKFLOW_GIT, CYC_WORKFLOW_PARENT_GIT)
    restored = source
    for edit in reversed(edits):
        assert restored.count(edit["new"]) == edit.get("count", 1)
        restored = restored.replace(edit["new"], edit["old"])
    assert static.git_blob(restored.encode()) == wanted
    return restored


def restore_clock_native(source):
    return restore_clock_ci_text(source, CLOCK_NATIVE_EDITS, CLOCK_NATIVE_PARENT_GIT)


def normalize_leaf_make_method(source):
    """Explicit one-method inverse for historical comparisons, never a ROOT swap."""
    new, old = CLOCK_MAKE_CONTROL_EDIT["new"], CLOCK_MAKE_CONTROL_EDIT["old"]
    if source.count(new) == 1:
        return source.replace(new, old, 1)
    assert source.count(new) == 0 and source.count(old) == 1
    return source


def clock_inputs():
    return sorted(set(three_inputs()) | {ROOT / name for name in CLOCK_SOURCE_PINS}
                  | {ROOT / name for name in CLOCK_LAUNCHER_PINS}
                  | {ROOT / CLOCK_LAUNCHER, ROOT / CLOCK_CONTROL_PARENT["path"], ROOT / CLOCK_DOC})


def clock_snapshot():
    result = {}
    for path in clock_inputs():
        assert path.is_file() and not path.is_symlink()
        raw = path.read_bytes()
        result[path.relative_to(ROOT).as_posix()] = {
            "bytes": len(raw), "sha256": static.sha(raw),
            "git_blob": static.git_blob(raw), "mode": stat.S_IMODE(path.stat().st_mode)}
    return result


def clock_control_methods(source):
    wanted = {"StaticAdmissionControls", "ThreeLeafIntegrationControls"}
    result = {}
    lines = source.splitlines(keepends=True)
    for node in ast.parse(source).body:
        if isinstance(node, ast.ClassDef) and node.name in wanted:
            for child in node.body:
                if isinstance(child, ast.FunctionDef) and child.name.startswith("test_"):
                    result[(node.name, child.name)] = "".join(lines[child.lineno - 1:child.end_lineno])
    assert len(result) == 56
    return result


def pure_clock_functions(source, root):
    """Eleven complete pure scalar/data functions; never import native machinery."""
    namespace = pure_three_leaf_functions(source, root)
    nodes = [node for node in ast.parse(source).body if isinstance(node, ast.FunctionDef)
             and node.name == "clocksource_delta_author_data_paths"]
    assert len(nodes) == 1 and not nodes[0].decorator_list
    exec(compile(ast.Module(body=nodes, type_ignores=[]),
                 "exact-clocksource-data-reader.pure-control", "exec"), namespace)
    return namespace


def pure_leaf_entry_filesystem(source):
    import os
    names = {"under", "identity", "emit_json", "require_root_output", "read_inputs",
             "inventory", "copy_stage", "exact_tests"}
    nodes = [node for node in ast.parse(source).body
             if isinstance(node, ast.FunctionDef) and node.name in names]
    assert len(nodes) == len(names) and {node.name for node in nodes} == names
    assert all(not node.decorator_list for node in nodes)
    namespace = {"Path": Path, "os": os, "stat": stat, "hashlib": hashlib,
                 "json": json, "ast": ast,
                 "IDENTITY_FIELDS": literal_assignment(source, "IDENTITY_FIELDS")}
    exec(compile(ast.Module(body=nodes, type_ignores=[]),
                 "exact-leaf-entry-filesystem.pure-control", "exec"), namespace)
    return namespace


def github_path_pattern(path, pattern):
    """Segment match: a single * never crosses /; ** spans path segments."""
    from fnmatch import fnmatchcase
    parts, patterns = tuple(path.split("/")), tuple(pattern.split("/"))

    def match(i, j):
        if j == len(patterns):
            return i == len(parts)
        if patterns[j] == "**":
            return match(i, j + 1) or (i < len(parts) and match(i + 1, j))
        return i < len(parts) and fnmatchcase(parts[i], patterns[j]) and match(i + 1, j + 1)

    return match(0, 0)


def clock_workflow_patterns(workflow, event):
    start = workflow.index("  " + event + ":\n")
    if event == "push":
        end = workflow.index("  pull_request:\n", start)
    else:
        end = workflow.index("\npermissions:\n", start)
    lines = workflow[start:end].splitlines()
    paths = []
    active = False
    for line in lines:
        if line == "    paths:":
            active = True
            continue
        if active:
            assert line.startswith("      - '") and line.endswith("'"), line
            paths.append(line[9:-1])
    assert paths and len(paths) == len(set(paths))
    return paths


def clock_ci_contract():
    make = restore_cyc_text((ROOT / "tools/linux_time64_native.mk").read_text(),
                            CYC_MAKE_EDITS, CYC_MAKE_GIT, CYC_MAKE_PARENT_GIT)
    workflow = restore_cyc_text((ROOT / ".github/workflows/native-linux-time64-values-v1.yml").read_text(),
                                CYC_WORKFLOW_EDITS, CYC_WORKFLOW_GIT, CYC_WORKFLOW_PARENT_GIT)
    old_make = restore_clock_ci_text(make, CLOCK_MAKE_EDITS, CLOCK_MAKE_PARENT_GIT)
    old_workflow = restore_clock_ci_text(workflow, CLOCK_WORKFLOW_EDITS, CLOCK_WORKFLOW_PARENT_GIT)
    # The complete restoration binds every original target, recipe and job.
    for component in CLOCK_COMPONENTS:
        label = component.replace("_", "-") + "-source"
        recipe = ("test-linux-time64-" + component + "-source:\n"
                  "\t$(call time64_alias_logged," + label + ",tools/run_linux_ktime_leaf_checks.py"
                  " --component " + component + ' --output "$(TIME64_NATIVE_WORK)/' + label + '")\n')
        assert make.count(recipe) == 1
        assert "--check" not in recipe and "--emit" not in recipe and "--write" not in recipe
    wanted = ("component: [values, arithmetic, timeval, calendar, predicates, jiffies, ktime, "
              "ktime_scalars, " + ", ".join(CLOCK_COMPONENTS) + "]")
    assert workflow.count(wanted) == 1
    for event in ("push", "pull_request"):
        current = clock_workflow_patterns(workflow, event)
        previous = clock_workflow_patterns(old_workflow, event)
        assert [item for item in current if item not in CLOCK_NEW_FILTERS] == previous
        assert set(CLOCK_NEW_FILTERS) <= set(current)
        dependencies = {("tools/run_linux_ktime_leaf_checks.py" if path == ROOT / CLOCK_LAUNCHER
                         else path.relative_to(ROOT).as_posix()) for path in clock_inputs()}
        for relative in dependencies:
            assert any(github_path_pattern(relative, pattern) for pattern in current), (event, relative)
    assert github_path_pattern("tests/fixtures/nested/child/data.py.txt", "tests/fixtures/**")
    assert not github_path_pattern("tests/fixtures/nested/child/data.py.txt", "tests/*")
    assert make[make.index("build-linux-time64-native:\n"):] == old_make[old_make.index("build-linux-time64-native:\n"):]
    assert workflow[workflow.index("\npermissions:\n"):].replace(wanted, "component: [values, arithmetic, timeval, calendar, predicates, jiffies, ktime, ktime_scalars]") == old_workflow[old_workflow.index("\npermissions:\n"):]
    return {"complete_native_recipes_unchanged": True, "prior_workflow_preserved_except_matrix": True,
            "new_source_targets": list(CLOCK_COMPONENTS), "new_nested_and_clock_filters": CLOCK_NEW_FILTERS}


def clock_model_journal(subject, functions, rows):
    values = set()
    with (OUTPUT / "clocksource_delta-model-observer.jsonl").open("w", encoding="utf-8") as stream:
        for case in rows:
            result, after = subject["cases"].expected(case)
            assert type(result) is int and 0 <= result < (1 << 64)
            assert after == case["args"] and len(after) == 4
            observation = {"id": case["id"], "entry": case["entry"], "alignment": 0,
                           "result": result, "arguments": functions["encoded_arguments"](case["args"]),
                           "roots": []}
            assert functions["validate_observation"](case, 0, observation, subject) == 0
            stream.write(json.dumps({"kind": "pure-model-synthetic-observation", "case": case,
                                     "reference_result": result, "observation": observation},
                                    sort_keys=True) + "\n")
            values.add(result)
    static.write_json(OUTPUT / "clocksource_delta-model-observer-summary.json",
                      {"component": "clocksource_delta", "vectors": len(rows),
                       "counts_by_export": {CLOCK_EXPORT: len(rows)},
                       "scope": "Independent integer model and synthetic recorder, not native calls",
                       "new_native_calls": 0, "new_library_loads": 0})
    return values


class StaticAdmissionControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.original = original_native().decode()
        cls.order_native = restore_three_leaf_native(restore_clock_native((ROOT / "tests/linux_time64_native.py").read_text()))
        cls.order_helper_raw = (ROOT / "tests/linux_time64_native_static.py").read_bytes()
        # Preserve the complete historical assertions on byte-inverted ancestors.
        # The static module itself is the current candidate; its globals are not patched.
        cls.native = restore_order_native(cls.order_native)
        cls.helper_raw = restore_order_static(cls.order_helper_raw.decode()).encode()
        cls.order_contract = json.loads((ROOT / ORDER_ABI).read_bytes())
        cls.parent_raw = (ROOT / static.PARENT).read_bytes()
        cls.contracts = {name: json.loads((ROOT / relative).read_bytes())
                         for name, relative in COMPONENT_ABIS.items()}
        assert static.git_blob((ROOT / COMPONENT_ABIS["timeval"]).read_bytes()) == EXTERNAL_TIMEVAL_ABI_GIT
        for name, pinned in EXTERNAL_COMPONENT_ABI_PINS.items():
            assert static.git_blob((ROOT / COMPONENT_ABIS[name]).read_bytes()) == pinned

    def test_three_complete_static_functions_inverse(self):
        result = static.source_binding(candidate=self.helper_raw, parent=self.parent_raw)
        self.assertEqual(set(result["functions"]), set(static.COPIED_FUNCTIONS))
        self.assertTrue(all(row["complete_inverse_equal"] for row in result["functions"].values()))

    def test_complete_latest_native_inverse(self):
        current = restore_r7_native(self.native)
        for old, new in reversed(NATIVE_EDITS):
            self.assertEqual(current.count(new), 1)
            current = current.replace(new, old, 1)
        self.assertEqual(current, self.original)
        self.assertEqual(static.git_blob(current.encode()), BASE_NATIVE_GIT)

    def test_all_seventeen_host_replay_and_provenance_blocks_unchanged(self):
        for name in RETAINED:
            with self.subTest(block=name):
                self.assertEqual(complete_block(self.native, name), complete_block(self.original, name))
        self.assertEqual(static.git_blob((ROOT / "tools/hia_ordinary_elf.py").read_bytes()), ORDINARY_ELF_GIT)
        self.assertIn("ordinary_elf.validate(", complete_block(self.native, "text_binding"))

    def test_existing_forty_two_control_methods_unchanged(self):
        counts = {}
        for name, wanted in CONTROL_PINS.items():
            raw = (ROOT / name).read_bytes()
            self.assertEqual(static.git_blob(raw), wanted)
            counts[name] = sum(isinstance(node, ast.FunctionDef) and node.name.startswith("test_")
                               for node in ast.walk(ast.parse(raw)))
        self.assertEqual(sorted(counts.values()), [17, 25])

    def test_all_six_component_metadata_shapes(self):
        for name, count in (("values", 5), ("arithmetic", 3), ("timeval", 1),
                            ("calendar", 1), ("predicates", 2), ("jiffies", 5)):
            with self.subTest(component=name):
                spec = static.composition(self.contracts[name])
                self.assertEqual((spec["objects"], spec["records"], spec["relocations"],
                                  spec["export_count"], spec["metadata_bytes"]),
                                 (1, count, 0, count, 32 + 320 * count))
                self.assertTrue(all(record[5] <= 6 for record in static.expected_records(self.contracts[name])))

    def test_invalid_contracts_are_refused(self):
        for name, initial in self.contracts.items():
            variants = []
            value = copy.deepcopy(initial); value["profile"] = "other"; variants.append(value)
            value = copy.deepcopy(initial); value["imports"] = ["foreign"]; variants.append(value)
            value = copy.deepcopy(initial); value["import_count"] = 1; variants.append(value)
            value = copy.deepcopy(initial); value["export_count"] -= 1; variants.append(value)
            if len(initial["exports"]) > 1:
                value = copy.deepcopy(initial); value["exports"][1]["name"] = value["exports"][0]["name"]; variants.append(value)
            else:
                value = copy.deepcopy(initial)
                value["exports"].append(copy.deepcopy(value["exports"][0]))
                value["export_count"] += 1
                variants.append(value)
            value = copy.deepcopy(initial); value["exports"][0]["scalar_register_words"] += 1; variants.append(value)
            value = copy.deepcopy(initial); value["exports"][0]["parameter_codes"] = [6, 6, 6, 6]; variants.append(value)
            value = copy.deepcopy(initial); value["exports"][0]["effect_mask"] = -1; variants.append(value)
            value = copy.deepcopy(initial); value["exports"][0]["metadata_contract"] = 0; variants.append(value)
            for index, value in enumerate(variants):
                with self.subTest(component=name, mutation=index), self.assertRaises(AssertionError):
                    static.composition(value)

    def test_changed_parent_and_derived_body_refused(self):
        with self.assertRaises(AssertionError):
            static.source_binding(candidate=self.helper_raw, parent=self.parent_raw + b"\n")
        old = b"assert 0<=at and at+len(expected)<=final_text['size']"
        self.assertEqual(self.helper_raw.count(old), 1)
        changed = self.helper_raw.replace(old, b"assert at>=0", 1)
        with self.assertRaises(AssertionError):
            static.source_binding(candidate=changed, parent=self.parent_raw)

    def test_active_build_is_static_before_stack(self):
        build = ast.parse(complete_block(self.native, "build"))
        calls = [(getattr(node.func, "attr", getattr(node.func, "id", "")), node.lineno)
                 for node in ast.walk(build) if isinstance(node, ast.Call)]
        self.assertNotIn("admit_and_link", [name for name, _ in calls])
        self.assertNotIn("CDLL", [name for name, _ in calls])
        position = {name: line for name, line in calls if name in ("admit_and_link_static", "measure_stack")}
        self.assertEqual(set(position), {"admit_and_link_static", "measure_stack"})
        self.assertLess(position["admit_and_link_static"], position["measure_stack"])
        withs = [node for node in ast.walk(build) if isinstance(node, ast.With)]
        self.assertTrue(any(isinstance(item.context_expr, ast.Name) and item.context_expr.id == "boundary"
                            for node in withs for item in node.items))
        admission = complete_block(self.native, "verify_admission")
        self.assertIn('if report["schema"] == LEGACY_BUILD_SCHEMA:', admission)
        self.assertIn('assert report["schema"] == BUILD_SCHEMA', admission)
        self.assertIn('assert report["schema"] == BUILD_SCHEMA', complete_block(self.native, "verify_build"))

    def test_synthetic_gate_and_process_handle_events_are_accepted(self):
        path = OUTPUT / "synthetic-allowed"
        path.mkdir()
        boundary = static.StaticLoadBoundary(path)
        with boundary:
            boundary.observe("ctypes.dlopen", (str(path / "gate.so"),))
            boundary.observe("ctypes.dlopen", (None,))
        self.assertEqual(boundary.state["status"], "PASS")
        self.assertEqual(boundary.state["subject_load_attempts"], 0)
        self.assertEqual(boundary.state["library_load_events"], [str(path / "gate.so"), None])
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])

    def test_caught_synthetic_subject_refusal_stays_fatal(self):
        path = OUTPUT / "synthetic-refused"
        path.mkdir()
        boundary = static.StaticLoadBoundary(path)
        with self.assertRaises(AssertionError):
            with boundary:
                with self.assertRaises(AssertionError):
                    boundary.observe("ctypes.dlopen", (str(path / "subject.so"),))
        self.assertEqual(boundary.state["status"], "FAIL")
        self.assertEqual(boundary.state["subject_load_attempts"], 1)
        self.assertEqual(boundary.state["forbidden_load_events"], [str(path / "subject.so")])
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])


    def test_all_function_global_dependencies_resolve(self):
        table = symtable.symtable(self.helper_raw.decode(), str(ROOT / "tests/linux_time64_native_static.py"), "exec")
        pending = list(table.get_children())
        checked = []
        while pending:
            block = pending.pop()
            pending.extend(block.get_children())
            for symbol in block.get_symbols():
                if symbol.is_referenced() and symbol.is_global():
                    name = symbol.get_name()
                    self.assertTrue(name in vars(static) or name in vars(builtins),
                                    (block.get_name(), name))
                    checked.append((block.get_name(), name))
        self.assertIn(("command", "subprocess"), checked)
        self.assertTrue(callable(static.subprocess.run))

    def test_single_object_extra_text_is_refused(self):
        original = {"size": 3, "data": b"ABC"}
        self.assertTrue(static.require_complete_text(original, dict(original))["complete_text_equal"])
        for linked in ({"size": 4, "data": b"ABCD"}, {"size": 4, "data": b"XABC"},
                       {"size": 3, "data": b"ABCD"}, {"size": 3, "data": b"ABD"}):
            with self.subTest(linked=linked), self.assertRaises(AssertionError):
                static.require_complete_text(original, linked)

    def test_caught_synthetic_malformed_event_stays_fatal(self):
        for index, arguments in enumerate(((), (17,), (b"\xff",))):
            path = OUTPUT / ("synthetic-malformed-" + str(index))
            path.mkdir()
            boundary = static.StaticLoadBoundary(path)
            with self.assertRaises(AssertionError):
                with boundary:
                    try:
                        boundary.observe("ctypes.dlopen", arguments)
                    except (AssertionError, UnicodeDecodeError):
                        pass
            self.assertEqual(boundary.state["status"], "FAIL")
            self.assertTrue(boundary.state["observer_errors"])
            self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])

    def test_load_observer_revoked_after_context(self):
        path = OUTPUT / "synthetic-revoked"
        path.mkdir()
        boundary = static.StaticLoadBoundary(path)
        with boundary:
            boundary.observe("ctypes.dlopen", (None,))
        before = copy.deepcopy(boundary.state)
        boundary.observe("ctypes.dlopen", (str(path / "not-observed-after-exit.so"),))
        self.assertEqual(boundary.state, before)
        self.assertFalse(boundary.active)

    def test_no_dynamic_subject_observer_remains_in_static_functions(self):
        text = self.helper_raw.decode()
        for name in static.COPIED_FUNCTIONS:
            whole = complete_block(text, name)
            self.assertNotIn("observe_generic", whole)
            self.assertFalse(any(isinstance(node, ast.Call) and
                                 getattr(node.func, "attr", None) in ("CDLL", "PyDLL")
                                 for node in ast.walk(ast.parse(whole))))


    def test_explicit_gnu_hash_link_and_reader_contract(self):
        source = self.helper_raw.decode()
        checked = check_gnu_link_command_contract(source)
        self.assertEqual(checked["recorded_argument_count"], 10)
        self.assertEqual(checked["sealed_descriptor_argument"], 9)
        whole = complete_block(source, "admit_and_link_static")
        variants = []
        for replacement in ("", "'--hash-style=sysv',", "'--hash-style=both',"):
            self.assertEqual(whole.count("'--hash-style=gnu',"), 1)
            changed = whole.replace("'--hash-style=gnu',", replacement, 1)
            self.assertEqual(source.count(whole), 1)
            variants.append(source.replace(whole, changed, 1))
        verifier = complete_block(source, "verify_static_link")
        for old, new in (
                ('["arguments"][:9]', '["arguments"][:8]'),
                ('len(commands[0]["arguments"]) == 10', 'len(commands[0]["arguments"]) == 9'),
                ('commands[0]["arguments"][9])', 'commands[0]["arguments"][8])')):
            self.assertEqual(verifier.count(old), 1)
            changed = verifier.replace(old, new, 1)
            self.assertEqual(source.count(verifier), 1)
            variants.append(source.replace(verifier, changed, 1))
        self.assertEqual(len(variants), 6)
        for index, changed in enumerate(variants):
            with self.subTest(source_mutation=index), self.assertRaises(AssertionError):
                check_gnu_link_command_contract(changed)

    def test_original_failed_elf_hash_sections_remain_refused(self):
        validator = (ROOT / "tools/hia_ordinary_elf.py").read_bytes()
        self.assertEqual(static.git_blob(validator), ORDINARY_ELF_GIT)
        allowed = {".text", ".dynamic", ".dynsym", ".dynstr", ".gnu.hash"}
        locations = [node.lineno for node in ast.walk(ast.parse(validator))
                     if isinstance(node, ast.Assert)
                     and ast.dump(node.test, include_attributes=False) == ast.dump(
                         ast.parse('section["name"] in {".text", ".dynamic", ".dynsym", '
                                   '".dynstr", ".gnu.hash"}', mode="eval").body,
                         include_attributes=False)]
        self.assertEqual(len(locations), 1)
        for name, pinned in FAILED_LINK_FIXTURES.items():
            with self.subTest(component=name):
                raw = (ROOT / pinned["path"]).read_bytes()
                self.assertEqual((len(raw), static.sha(raw)), (pinned["bytes"], pinned["sha256"]))
                parsed = elf_sections_only(raw)
                unexpected = [section for section in parsed["sections"].values()
                              if section["flags"] & 2 and section["size"]
                              and section["name"] not in allowed]
                self.assertEqual([(section["name"], section["type"], section["flags"],
                                   section["offset"], section["size"]) for section in unexpected],
                                 [(".hash", 5, 2, pinned["hash_offset"], pinned["hash_bytes"])])
                tags = dict((tag, value) for tag, value in struct.iter_unpack(
                    "<qQ", parsed["sections"][".dynamic"]["data"]) if tag)
                self.assertEqual(tags[4], pinned["hash_offset"])
                self.assertIn(0x6ffffef5, tags)
                exports = [row["name"] for row in self.contracts[name]["exports"]]
                try:
                    ordinary_elf.validate(raw, parsed, exports)
                except AssertionError as error:
                    trace = error.__traceback__
                    while trace.tb_next is not None:
                        trace = trace.tb_next
                    self.assertIs(trace.tb_frame.f_code, ordinary_elf.validate.__code__)
                    self.assertEqual(trace.tb_lineno, locations[0])
                else:
                    self.fail("Original dual-hash ELF was unexpectedly admitted")
                self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])


    def test_complete_frozen_r5_inverse(self):
        restored = restore_r7_native(self.native)
        for old, new in reversed(JIFFIES_PUBLIC_EDITS):
            self.assertEqual(restored.count(new), 1)
            restored = restored.replace(new, old, 1)
        for old, new in reversed(SCALAR_CAMPAIGN_EDITS):
            self.assertEqual(restored.count(new), 1)
            restored = restored.replace(new, old, 1)
        self.assertEqual(static.git_blob(restored.encode()), PREVIOUS_STATIC_NATIVE_GIT)

    def test_scalar_and_readonly_campaign_alignment_contract(self):
        policy = check_campaign_alignment_contract(self.native)
        self.assertFalse(policy["native_function_executed"])
        expected = {"values": [0, 1], "arithmetic": [0, 1], "timeval": [0, 1],
                    "calendar": [0], "predicates": [0, 1], "jiffies": [0]}
        for name, contract in self.contracts.items():
            codes = [code for row in contract["exports"] for code in row["parameter_codes"]]
            key = "contains_borrowed_view" if any(code in (6, 7) for code in codes) else "scalar_only"
            self.assertEqual(policy[key], expected[name])
        calendar = self.contracts["calendar"]["exports"]
        predicates = self.contracts["predicates"]["exports"]
        self.assertEqual([(row["parameter_codes"], row["result_code"], row["effect_mask"],
                           row["scalar_register_words"]) for row in calendar],
                         [([1, 1, 1, 1, 1, 1], 1, 8, 6)])
        self.assertEqual([(row["parameter_codes"], row["result_code"], row["effect_mask"],
                           row["scalar_register_words"]) for row in predicates],
                         [([6, 6], 1, 10, 4), ([6], 1, 10, 2)])
        whole = complete_block(self.native, "campaign_alignments")
        variants = []
        for old, new in (("code in (6, 7)", "code == 7"),
                         ("else (0,)", "else ALIGNMENTS"),
                         ("any(code", "all(code")):
            self.assertEqual(whole.count(old), 1)
            variants.append(self.native.replace(whole, whole.replace(old, new, 1), 1))
        for name in ("run_host", "verify_host"):
            original = complete_block(self.native, name)
            old = "alignments = campaign_alignments(subject)"
            self.assertEqual(original.count(old), 1)
            changed = original.replace(old, "alignments = ALIGNMENTS", 1)
            variants.append(self.native.replace(original, changed, 1))
        original = complete_block(self.native, "run_host")
        changed = original.replace("for alignment in alignments:", "for alignment in ALIGNMENTS:", 1)
        self.assertNotEqual(original, changed)
        variants.append(self.native.replace(original, changed, 1))
        self.assertEqual(len(variants), 6)
        for index, source in enumerate(variants):
            with self.subTest(alignment_mutation=index), self.assertRaises(AssertionError):
                check_campaign_alignment_contract(source)
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])

    def test_complete_frozen_r6_native_and_helper_inverse(self):
        restored = restore_r7_native(self.native)
        for old, new in reversed(JIFFIES_PUBLIC_EDITS):
            self.assertEqual(restored.count(new), 1)
            restored = restored.replace(new, old, 1)
        self.assertEqual(static.git_blob(restored.encode()), R6_STATIC_NATIVE_GIT)
        restored_helper = self.helper_raw.decode()
        for old, new in reversed(HELPER_R7_EDITS):
            self.assertEqual(restored_helper.count(new), 1)
            restored_helper = restored_helper.replace(new, old, 1)
        self.assertEqual(static.git_blob(restored_helper.encode()), R6_STATIC_HELPER_GIT)
        for name in (*static.COPIED_FUNCTIONS, "source_binding", "expected_records",
                     "checked_source", "original_dependencies", "verify_static_link",
                     "require_complete_text", "StaticLoadBoundary"):
            self.assertEqual(complete_block(self.helper_raw.decode(), name),
                             complete_block(restored_helper, name))

    def test_only_exact_published_jiffies_bool_contract_is_admitted(self):
        expected = [
            ["native_linux_time_after64_v1", 2, [1, 1], 5, 0, 2, 0, 1],
            ["native_linux_time_before64_v1", 2, [1, 1], 5, 0, 2, 0, 1],
            ["native_linux_time_after_eq64_v1", 2, [1, 1], 5, 0, 2, 0, 1],
            ["native_linux_time_before_eq64_v1", 2, [1, 1], 5, 0, 2, 0, 1],
            ["native_linux_time_in_range64_v1", 2, [1, 1, 1], 5, 0, 3, 0, 1],
        ]
        original = self.contracts["jiffies"]
        self.assertEqual(static.checked_jiffies_records(original), expected)
        self.assertEqual(static.expected_records(original), expected)
        variants = []
        for key, value in (("result_code", 1), ("effect_mask", 8),
                           ("metadata_contract", 2), ("parameter_codes", [6]),
                           ("scalar_register_words", 3),
                           ("name", "foreign_bool_export"),
                           ("canonical_result_values", [False, True]),
                           ("metadata_contract", True), ("effect_mask", False)):
            changed = copy.deepcopy(original)
            changed["exports"][0][key] = value
            variants.append(changed)
        changed = copy.deepcopy(original)
        changed["exports"] = changed["exports"][:-1]
        changed["export_count"] = 4
        variants.append(changed)
        changed = copy.deepcopy(original)
        changed["exports"].reverse()
        variants.append(changed)
        changed = copy.deepcopy(original)
        changed["source"] = "src/foreign_bool.hepta"
        variants.append(changed)
        changed = copy.deepcopy(original)
        changed["source_identity"]["sha256"] = "0" * 64
        variants.append(changed)
        for name, contract in self.contracts.items():
            if name == "jiffies":
                continue
            changed = copy.deepcopy(contract)
            for row in changed["exports"]:
                row.update(result="bool", result_code=5,
                           canonical_result_values=[0, 1])
            variants.append(changed)
        self.assertEqual(len(variants), 18)
        for index, changed in enumerate(variants):
            with self.subTest(contract_mutation=index), self.assertRaises(AssertionError):
                static.composition(changed)
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])

    def test_jiffies_whole_source_and_abi_bytes_are_pinned(self):
        source = (ROOT / static.JIFFIES_PINS["source"]["path"]).read_bytes()
        abi = (ROOT / static.JIFFIES_PINS["abi"]["path"]).read_bytes()
        contract = self.contracts["jiffies"]
        self.assertEqual(static.pinned_jiffies_records(contract, source, abi),
                         static.expected_records(contract))
        source_variants = [source + b"\n", source[:-1]]
        for offset in (0, len(source) // 2, len(source) - 1):
            changed = bytearray(source)
            changed[offset] ^= 1
            source_variants.append(bytes(changed))
        for index, changed in enumerate(source_variants):
            with self.subTest(source_mutation=index), self.assertRaises(AssertionError):
                static.pinned_jiffies_records(contract, changed, abi)
        for index, changed in enumerate((abi + b"\n", abi[:-1],
                                        json.dumps(contract, sort_keys=True).encode())):
            with self.subTest(abi_mutation=index), self.assertRaises(AssertionError):
                static.pinned_jiffies_records(contract, source, changed)
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])

    def test_public_bool_corpus_and_locked_linux_consumers_are_preserved(self):
        assignments = {}
        for node in ast.parse(self.native).body:
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name) and target.id in (
                            "RESULT_KINDS", "COMPONENTS", "CORPUS_MODULES"):
                        self.assertNotIn(target.id, assignments)
                        assignments[target.id] = ast.literal_eval(node.value)
        self.assertEqual(assignments["RESULT_KINDS"], {1: "u64", 5: "bool"})
        self.assertEqual(tuple(assignments["COMPONENTS"]),
                         ("values", "arithmetic", "timeval", "calendar", "predicates", "jiffies", "ktime", "ktime_scalars"))
        self.assertEqual(assignments["CORPUS_MODULES"],
                         {"jiffies": ("linux_jiffies64_native_cases", "linux_jiffies64_native_cases"),
                          "ktime": ("linux_ktime_units_native_cases", "linux_ktime_units_native_cases")})
        for name in ("component", "locked_linux_paths", "validate_cases",
                     "loaded_exports", "run_host", "verify_host"):
            self.assertEqual(complete_block(self.native, name), complete_block(self.original, name))
        self.assertIn("paths.update(locked_linux_paths(subject))",
                      complete_block(self.native, "source_paths"))
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])



    def test_ktime_complete_r7_inverse_and_refusal(self):
        published = restore_published_ktime_native(self.native)
        self.assertEqual(static.git_blob(published.encode()), PUBLISHED_KTIME_NATIVE_GIT)
        restored = restore_r7_native(self.native)
        expected = self.original
        for old, new in NATIVE_EDITS:
            self.assertEqual(expected.count(old), 1)
            expected = expected.replace(old, new, 1)
        self.assertEqual(restored, expected)
        self.assertEqual(static.git_blob(restored.encode()), R7_NATIVE_GIT)
        self.assertEqual(static.git_blob(self.helper_raw), R7_STATIC_HELPER_GIT)
        variants = [
            self.native.replace('"ktime": "linux_ktime_units_v1"', '"ktime": "foreign_leaf"', 1),
            self.native.replace("    paths.update(ktime_author_data_paths(subject))",
                                "    paths.update(())", 1),
            self.native.replace('"bytes": 86483', '"bytes": 86482', 1),
            self.native.replace('"linux_ktime_units_native_cases", "linux_ktime_units_native_cases"',
                                '"foreign_ktime_cases", "linux_ktime_units_native_cases"', 1),
        ]
        for changed in variants:
            self.assertNotEqual(changed, self.native)
            with self.assertRaises(AssertionError):
                restore_r7_native(changed)

    def test_ktime_scalar_abi_and_seventh_registry(self):
        registry = literal_assignment(restore_r8_native(self.native), "COMPONENTS")
        self.assertEqual(literal_assignment(self.native, "COMPONENTS"),
                         registry | {"ktime_scalars": "linux_ktime_scalars_v1"})
        self.assertEqual(tuple(registry),
                         ("values", "arithmetic", "timeval", "calendar", "predicates", "jiffies", "ktime"))
        self.assertEqual(registry["ktime"], "linux_ktime_units_v1")
        self.assertEqual(registry, literal_assignment(restore_r7_native(self.native), "COMPONENTS")
                         | {"ktime": "linux_ktime_units_v1"})
        contract = json.loads((ROOT / KTIME_ABI).read_bytes())
        expected = [[name, 2, [1], 1, 8, 1, 0, 1] for name in
                    ("native_linux_ktime_to_us_v1", "native_linux_ktime_to_ms_v1")]
        self.assertEqual(static.expected_records(contract), expected)
        self.assertEqual(static.composition(contract),
                         {"roles": ["time64"], "exports": [row[0] for row in expected],
                          "objects": 1, "records": 2, "relocations": 0,
                          "export_count": 2, "metadata_bytes": 672})
        corpus = literal_assignment(self.native, "CORPUS_MODULES")
        self.assertEqual(corpus, literal_assignment(restore_r7_native(self.native), "CORPUS_MODULES")
                         | {"ktime": ("linux_ktime_units_native_cases", "linux_ktime_units_native_cases")})
        self.assertEqual(corpus, literal_assignment(restore_published_ktime_native(self.native), "CORPUS_MODULES"))
        self.assertEqual(contract["buffers"], 0)
        self.assertEqual(contract["state"], 0)
        self.assertEqual(contract["input_domain"]["raw_max"], (1 << 64) - 1)
        self.assertTrue(all("negative values are data" in row["output_encoding"]
                            for row in contract["exports"]))
        wrong_bool = copy.deepcopy(contract)
        for row in wrong_bool["exports"]:
            row.update(result="bool", result_code=5, canonical_result_values=[0, 1], effect_mask=0)
        with self.assertRaises(AssertionError):
            static.composition(wrong_bool)

    def test_ktime_full_author_data_and_source_pins(self):
        for relative, pin in KTIME_CONTROL_PINS.items():
            path = ROOT / relative
            self.assertEqual(path.resolve(), path)
            self.assertTrue(path.is_file() and not path.is_symlink())
            raw = path.read_bytes()
            self.assertEqual({"bytes": len(raw), "sha256": static.sha(raw),
                              "git_blob": static.git_blob(raw),
                              "mode": stat.S_IMODE(path.stat().st_mode)}, pin)
        adapter = (ROOT / KTIME_ADAPTER).read_text()
        self.assertIn("import linux_ktime_units_v1_cases as original", adapter)
        self.assertIn("import linux_ktime_units_v1_reference as reference", adapter)
        self.assertIn("def selected_cases():", adapter)
        self.assertIn("def expected(case):", adapter)
        author_pins = literal_assignment((ROOT / KTIME_AUTHOR).read_text(), "PINS")
        selected = tuple({key: row[key] for key in ("path", "bytes", "sha256", "git_blob", "mode")}
                         for row in author_pins if row["path"] in {
                             "src/linux_calendar64_values_v1.hepta",
                             "tests/fixtures/linux_ktime_units_v1/generate_hia_selfhost.py.txt",
                             "tests/fixtures/linux_ktime_units_v1/hia_selfhost_signed.py.txt"})
        current = literal_assignment(self.native, "KTIME_AUTHOR_DATA_PINS")
        self.assertEqual(len(selected), 3)
        self.assertEqual({row["path"]: row for row in current}, {row["path"]: row for row in selected})
        contract = json.loads((ROOT / KTIME_ABI).read_bytes())
        profile_rows = {row["path"]: row for row in contract["profile_evidence"]}
        for row in current:
            self.assertEqual(row, {key: profile_rows[row["path"]][key] for key in row})
        lock = json.loads((ROOT / contract["linux_reference"]["lock"]).read_bytes())
        self.assertEqual(lock["commit"], contract["linux_reference"]["commit"])
        self.assertEqual(len(lock["files"]), 9)
        self.assertEqual({row["path"] for row in lock["files"]},
                         {row["path"] for row in author_pins if row["repository"] == "torvalds/linux"})
        self.assertTrue(all(row["local_path"] == row["path"] for row in lock["files"]))

    def test_ktime_data_reader_and_original_component_branches(self):
        with tempfile.TemporaryDirectory(prefix="ktime-data-", dir=OUTPUT) as name:
            root = Path(name).resolve()
            reader = pure_ktime_reader(self.native, root)
            for component in COMPONENT_ABIS:
                self.assertEqual(reader({"name": component}), set())
            self.assertEqual(list(root.rglob("*")), [])
            paths = copy_ktime_data(root, self.native)
            self.assertEqual(reader({"name": "ktime"}), set(paths))
            for path in paths:
                original = ROOT / path.relative_to(root)
                self.assertEqual(path.read_bytes(), original.read_bytes())
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), stat.S_IMODE(original.stat().st_mode))

    def test_ktime_data_reader_rejects_corruption_and_identity_drift(self):
        with tempfile.TemporaryDirectory(prefix="ktime-data-negative-", dir=OUTPUT) as name:
            root = Path(name).resolve()
            paths = copy_ktime_data(root, self.native)
            reader = pure_ktime_reader(self.native, root)
            for path in paths:
                raw = path.read_bytes()
                changed = bytearray(raw)
                changed[len(raw) // 2] ^= 1
                for candidate in (raw + b"\n", raw[:-1], bytes(changed)):
                    path.write_bytes(candidate)
                    with self.assertRaises(AssertionError):
                        reader({"name": "ktime"})
                    path.write_bytes(raw)
                path.unlink()
                with self.assertRaises(AssertionError):
                    reader({"name": "ktime"})
                path.symlink_to(ROOT / path.relative_to(root))
                with self.assertRaises(AssertionError):
                    reader({"name": "ktime"})
                path.unlink()
                path.write_bytes(raw)
                path.chmod(0o600)
                with self.assertRaises(AssertionError):
                    reader({"name": "ktime"})
                path.chmod(0o644)
            self.assertEqual(reader({"name": "ktime"}), set(paths))

    def test_ktime_nonpython_data_reachability_is_explicit(self):
        whole = complete_block(restore_r8_native(self.native), "source_paths")
        addition = "    paths.update(ktime_author_data_paths(subject))\n"
        self.assertEqual(whole.count(addition), 1)
        self.assertLess(whole.index(addition), whole.index("    pending = list(paths)"))
        self.assertEqual(whole.replace(addition, "", 1),
                         complete_block(restore_r7_native(self.native), "source_paths"))
        self.assertIn('if path.suffix != ".py":\n            continue', whole)
        pins = literal_assignment(self.native, "KTIME_AUTHOR_DATA_PINS")
        self.assertEqual([Path(row["path"]).suffix for row in pins], [".hepta", ".txt", ".txt"])
        reader = ast.parse(complete_block(self.native, "ktime_author_data_paths"))
        called_names = {node.func.id for node in ast.walk(reader)
                        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
        self.assertFalse(called_names & {"compile", "exec", "eval", "__import__"})
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])



    def test_scalar_eighth_component_and_complete_inverse(self):
        restored = restore_r8_native(self.native)
        self.assertEqual(static.git_blob(restored.encode()), SCALARS_PREVIOUS_NATIVE_GIT)
        registry = literal_assignment(self.native, "COMPONENTS")
        self.assertEqual(tuple(registry), ("values", "arithmetic", "timeval", "calendar",
                                         "predicates", "jiffies", "ktime", "ktime_scalars"))
        self.assertEqual(registry, literal_assignment(restored, "COMPONENTS")
                         | {"ktime_scalars": "linux_ktime_scalars_v1"})
        self.assertEqual(literal_assignment(self.native, "CORPUS_MODULES"),
                         literal_assignment(restored, "CORPUS_MODULES"))
        for node in ast.parse(restored).body:
            if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name != "source_paths":
                self.assertEqual(complete_block(self.native, node.name), complete_block(restored, node.name))
        self.assertEqual(static.git_blob(self.helper_raw), R7_STATIC_HELPER_GIT)
        changed = [
            self.native.replace('"ktime_scalars": "linux_ktime_scalars_v1"',
                                '"ktime_scalars": "wrong_leaf"', 1),
            self.native.replace("    paths.update(ktime_scalars_author_data_paths(subject))",
                                "    paths.update(())", 1),
            self.native.replace('"bytes": 1644', '"bytes": 1643', 1),
        ]
        for source in changed:
            self.assertNotEqual(source, self.native)
            with self.assertRaises(AssertionError):
                restore_r8_native(source)

    def test_scalar_full_source_pins_and_ordinary_u64_abi(self):
        for relative, pin in (SCALARS_SOURCE_PINS | SCALARS_ENTRY_PINS).items():
            path = ROOT / relative
            self.assertEqual(path.resolve(), path)
            self.assertTrue(path.is_file() and not path.is_symlink())
            raw = path.read_bytes()
            self.assertEqual({"bytes": len(raw), "sha256": static.sha(raw),
                              "git_blob": static.git_blob(raw),
                              "mode": stat.S_IMODE(path.stat().st_mode)}, pin)
        author = ast.parse((ROOT / SCALARS_AUTHOR).read_text())
        found = [node.value for node in author.body if isinstance(node, ast.Assign)
                 and any(isinstance(target, ast.Name) and target.id == "PINS" for target in node.targets)]
        self.assertEqual(len(found), 1)
        call = found[0]
        self.assertIsInstance(call, ast.Call)
        self.assertEqual(ast.dump(call.func), ast.dump(ast.parse("json.loads", mode="eval").body))
        self.assertEqual((len(call.args), call.keywords), (1, []))
        author_pins = json.loads(ast.literal_eval(call.args[0]))
        data = literal_assignment(self.native, "KTIME_SCALARS_AUTHOR_DATA_PINS")
        selected = {row["path"]: {key: row[key] for key in ("path", "bytes", "sha256", "git_blob", "mode")}
                    for row in author_pins if row["path"] in {item["path"] for item in data}}
        self.assertEqual(len(selected), 3)
        self.assertEqual(selected, {row["path"]: row for row in data})
        contract = json.loads((ROOT / SCALARS_ABI).read_bytes())
        names = ("native_linux_ktime_to_ns_v1", "native_linux_ns_to_ktime_v1",
                 "native_linux_us_to_ktime_v1", "native_linux_ms_to_ktime_v1",
                 "native_linux_ktime_add_us_v1", "native_linux_ktime_add_ms_v1",
                 "native_linux_ktime_sub_us_v1", "native_linux_ktime_sub_ms_v1",
                 "native_linux_ktime_add_unsafe_v1")
        expected = [[name, 2, [1] * (1 if index < 4 else 2), 1, 0,
                     1 if index < 4 else 2, 0, 1] for index, name in enumerate(names)]
        self.assertEqual(static.expected_records(contract), expected)
        self.assertEqual(static.composition(contract),
                         {"roles": ["time64"], "exports": list(names), "objects": 1,
                          "records": 9, "relocations": 0, "export_count": 9, "metadata_bytes": 2912})
        self.assertEqual((contract["buffers"], contract["state"], contract["imports"]), (0, 0, []))
        self.assertEqual(contract["source_counts"], {"functions": 9, "blocks": 9, "instructions": 26})
        wrong = copy.deepcopy(contract)
        for row in wrong["exports"]:
            row.update(result="bool", result_code=5, canonical_result_values=[0, 1])
        with self.assertRaises(AssertionError):
            static.composition(wrong)

    def test_scalar_data_reader_scope_and_refusals(self):
        with tempfile.TemporaryDirectory(prefix="scalar-data-", dir=OUTPUT) as name:
            root = Path(name).resolve()
            reader = pure_scalar_data_reader(self.native, root)
            for component in literal_assignment(restore_r8_native(self.native), "COMPONENTS"):
                self.assertEqual(reader({"name": component}), set())
            self.assertEqual(list(root.rglob("*")), [])
            pins = literal_assignment(self.native, "KTIME_SCALARS_AUTHOR_DATA_PINS")
            paths = []
            for pin in pins:
                path = root / pin["path"]
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes((ROOT / pin["path"]).read_bytes())
                path.chmod(pin["mode"])
                paths.append(path)
            self.assertEqual(reader({"name": "ktime_scalars"}), set(paths))
            self.assertEqual(pure_ktime_reader(self.native, root)({"name": "ktime_scalars"}), set())
            for path in paths:
                raw = path.read_bytes()
                flipped = bytearray(raw)
                flipped[len(raw) // 2] ^= 1
                for changed in (raw + b"\n", raw[:-1], bytes(flipped)):
                    path.write_bytes(changed)
                    with self.assertRaises(AssertionError):
                        reader({"name": "ktime_scalars"})
                    path.write_bytes(raw)
                path.chmod(0o600)
                with self.assertRaises(AssertionError):
                    reader({"name": "ktime_scalars"})
                path.chmod(0o644)
                path.unlink()
                with self.assertRaises(AssertionError):
                    reader({"name": "ktime_scalars"})
                path.symlink_to(ROOT / path.relative_to(root))
                with self.assertRaises(AssertionError):
                    reader({"name": "ktime_scalars"})
                path.unlink()
                path.write_bytes(raw)
                path.chmod(0o644)
            self.assertEqual(reader({"name": "ktime_scalars"}), set(paths))


    def test_scalar_source_closure_preserves_all_previous_components(self):
        old = restore_r8_native(self.native)
        whole = complete_block(self.native, "source_paths")
        addition = "    paths.update(ktime_scalars_author_data_paths(subject))\n"
        self.assertEqual(whole.count(addition), 1)
        self.assertLess(whole.index(addition), whole.index("    pending = list(paths)"))
        self.assertEqual(whole.replace(addition, "", 1), complete_block(old, "source_paths"))
        self.assertEqual(complete_block(self.native, "ktime_author_data_paths"),
                         complete_block(old, "ktime_author_data_paths"))
        paths = literal_assignment(self.native, "KTIME_SCALARS_AUTHOR_DATA_PINS")
        self.assertEqual([row["path"] for row in paths],
                         ["src/linux_jiffies64_v1.hepta",
                          "tests/fixtures/linux_ktime_units_v1/generate_hia_selfhost.py.txt",
                          "tests/fixtures/linux_ktime_units_v1/hia_selfhost_signed.py.txt"])
        self.assertEqual([Path(row["path"]).suffix for row in paths], [".hepta", ".txt", ".txt"])
        tree = ast.parse(complete_block(self.native, "ktime_scalars_author_data_paths"))
        names = {node.func.id for node in ast.walk(tree)
                 if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
        self.assertFalse(names & {"compile", "exec", "eval", "__import__"})
        self.assertEqual(len(inputs()), 49)
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])

    def test_scalar_source_entry_inputs_and_refusal_contract(self):
        source = (ROOT / SCALARS_ENTRY).read_text()
        self.assertEqual(literal_assignment(source, "SOURCE_PINS"), SCALARS_SOURCE_PINS)
        self.assertEqual(literal_assignment(source, "EXPECTED_TESTS"), 14)
        self.assertEqual(literal_assignment(source, "EXPECTED_VECTORS"), 14092)
        functions = pure_scalar_entry_filesystem(source)
        tests = (ROOT / "tests/test_linux_ktime_scalars_v1.py").read_bytes()
        self.assertEqual(len(functions["exact_tests"](tests)), 14)
        self.assertIn('os.environ["HEPTA_KTIME_SCALAR_EVIDENCE"] = str(work)', source)
        self.assertIn('sys.path[:0] = [str(stage / "tests"), str(stage / "tools")]', source)
        self.assertIn('run_name="ktime_scalar_source_entry"', source)
        self.assertIn('report["driver_unchanged"]', source)
        self.assertIn('and not forbidden and not refused', source)
        with tempfile.TemporaryDirectory(prefix="scalar-source-stage-", dir=OUTPUT) as name:
            base = Path(name).resolve()
            original = base / "original"
            original.mkdir()
            for relative, pin in SCALARS_SOURCE_PINS.items():
                destination = original / relative
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes((ROOT / relative).read_bytes())
                destination.chmod(pin["mode"])
            before, buffers = functions["read_inputs"](original)
            stage = base / "stage"
            copied = functions["copy_stage"](original, stage, before, buffers)
            self.assertEqual(set(copied), set(SCALARS_SOURCE_PINS))
            self.assertEqual(functions["inventory"](stage), set(SCALARS_SOURCE_PINS))
            for relative in copied:
                for field in ("bytes", "mode", "sha256", "git_blob"):
                    self.assertEqual(copied[relative][field], before[relative][field])
            fresh = base / "fresh"
            self.assertEqual(functions["require_root_output"](original, fresh), (original, fresh))
            for bad in (Path("relative-output"), original / "inside", base, stage):
                with self.assertRaises(ValueError):
                    functions["require_root_output"](original, bad)
            extra = stage / "unexpected"
            extra.write_bytes(b"unexpected")
            with self.assertRaises(ValueError):
                functions["inventory"](stage)
            extra.unlink()
            import os
            os.mkfifo(extra)
            with self.assertRaises(ValueError):
                functions["inventory"](stage)
            extra.unlink()
            target = original / "src/linux_ktime_scalars_v1.hepta"
            raw = target.read_bytes()
            target.write_bytes(raw + b"\n")
            with self.assertRaises(ValueError):
                functions["read_inputs"](original)
            target.write_bytes(raw)
            target.chmod(0o600)
            with self.assertRaises(ValueError):
                functions["read_inputs"](original)
            target.chmod(0o644)
            target.unlink()
            target.symlink_to(ROOT / "src/linux_ktime_scalars_v1.hepta")
            with self.assertRaises(ValueError):
                functions["read_inputs"](original)
            target.unlink()
            target.write_bytes(raw)
            target.chmod(0o644)
            self.assertEqual(functions["read_inputs"](original)[0], before)

    def test_scalar_make_workflow_and_raw_word_campaign(self):
        make = (ROOT / "tools/linux_time64_native.mk").read_text()
        workflow = (ROOT / ".github/workflows/native-linux-time64-values-v1.yml").read_text()
        make = restore_clock_ci_text(make, CLOCK_MAKE_EDITS, CLOCK_MAKE_PARENT_GIT)
        workflow = restore_clock_ci_text(workflow, CLOCK_WORKFLOW_EDITS, CLOCK_WORKFLOW_PARENT_GIT)
        for old, new in reversed(SCALARS_MAKE_EDITS):
            self.assertEqual(make.count(new), 1)
            make = make.replace(new, old, 1)
        self.assertEqual(static.git_blob(make.encode()), "c5c5f3a90d6e18905abdfccd8ae4c67d0076fe6d")
        for old, new in reversed(SCALARS_WORKFLOW_EDITS):
            self.assertEqual(workflow.count(new), 1)
            workflow = workflow.replace(new, old, 1)
        self.assertEqual(static.git_blob(workflow.encode()), "d9950eccb2456d8818b4cf59e5be1f260f5389f3")
        current_make = (ROOT / "tools/linux_time64_native.mk").read_text()
        self.assertIn('test-linux-time64-ktime_scalars-source:', current_make)
        self.assertIn('tools/run_linux_ktime_scalars_v1_checks.py --root "$(CURDIR)" --output ', current_make)
        self.assertNotIn("-B tests/test_linux_ktime_scalars_v1.py", current_make)
        self.assertEqual(literal_assignment(self.native, "CORPUS_MODULES"),
                         literal_assignment(restore_r8_native(self.native), "CORPUS_MODULES"))
        self.assertEqual(complete_block(self.native, "campaign_alignments"),
                         complete_block(restore_r8_native(self.native), "campaign_alignments"))
        self.assertIn("else (0,)", complete_block(self.native, "campaign_alignments"))
        contract = json.loads((ROOT / SCALARS_ABI).read_bytes())
        self.assertTrue(all(all(code == 1 for code in row["parameter_codes"])
                            and row["result_code"] == 1 for row in contract["exports"]))
        current_workflow = (ROOT / ".github/workflows/native-linux-time64-values-v1.yml").read_text()
        patterns = [line.split("'")[1] for line in current_workflow.splitlines()
                    if line.strip().startswith("- '") and len(line.split("'")) == 3]
        from fnmatch import fnmatchcase
        for relative in SCALARS_SOURCE_PINS | SCALARS_ENTRY_PINS:
            self.assertTrue(any(fnmatchcase(relative, pattern) for pattern in patterns), relative)
        self.assertTrue(clock_ci_contract()["complete_native_recipes_unchanged"])
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])


    def test_order_full_inverse_and_all_thirty_five_original_methods(self):
        self.assertEqual(restore_order_native(self.order_native), self.native)
        self.assertEqual(restore_order_static(self.order_helper_raw.decode()).encode(), self.helper_raw)
        self.assertEqual(static.git_blob(self.native.encode()), ORDER_PREVIOUS_NATIVE_GIT)
        self.assertEqual(static.git_blob(self.helper_raw), ORDER_PREVIOUS_STATIC_GIT)
        parent = (ROOT / ORDER_CONTROL_PARENT["path"]).read_bytes()
        self.assertEqual({"bytes": len(parent), "sha256": static.sha(parent),
                          "git_blob": static.git_blob(parent),
                          "mode": stat.S_IMODE((ROOT / ORDER_CONTROL_PARENT["path"]).stat().st_mode)},
                         {k: ORDER_CONTROL_PARENT[k] for k in ("bytes", "sha256", "git_blob", "mode")})
        prior = complete_control_methods(parent.decode())
        current = complete_control_methods(Path(__file__).read_text())
        self.assertEqual(len(prior), 35)
        self.assertEqual(len(current), 45)
        self.assertEqual({name: current[name] for name in prior}, prior)
        for old, new, changed in ((self.native, self.order_native, "source_paths"),
                                   (self.helper_raw.decode(), self.order_helper_raw.decode(), "composition")):
            for node in ast.parse(old).body:
                if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name != changed:
                    self.assertEqual(complete_block(new, node.name), complete_block(old, node.name))
        for source, restore, needle in (
                (self.order_native, restore_order_native, '"ktime_order": "linux_ktime_order_v1"'),
                (self.order_helper_raw.decode(), restore_order_static, "    if order:")):
            self.assertIn(needle, source)
            changed = source.replace(needle, needle + " ", 1)
            with self.assertRaises(AssertionError):
                restore(changed)
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])

    def test_order_registry_adapter_and_raw_loader_are_exact(self):
        self.assertEqual(literal_assignment(self.order_native, "COMPONENTS"),
                         literal_assignment(self.native, "COMPONENTS")
                         | {"ktime_order": "linux_ktime_order_v1"})
        self.assertEqual(literal_assignment(self.order_native, "CORPUS_MODULES"),
                         literal_assignment(self.native, "CORPUS_MODULES")
                         | {"ktime_order": ("linux_ktime_order_native_cases", "linux_ktime_order_native_cases")})
        for name in ("component", "locked_linux_paths", "validate_cases", "loaded_exports",
                     "run_host", "verify_host", "text_binding", "measure_stack", "verify_build"):
            self.assertEqual(complete_block(self.order_native, name), complete_block(self.native, name))
        self.assertIn("function.restype = ctypes.c_uint64", complete_block(self.order_native, "loaded_exports"))
        self.assertNotIn("ctypes.c_bool", self.order_native)
        self.assertIn('type(observation["result"]) is int',
                      complete_block(self.order_native, "validate_observation"))
        self.assertEqual(literal_assignment(self.order_native, "RESULT_KINDS"), {1: "u64", 5: "bool"})
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])

    def test_order_exact_mixed_contract_and_legacy_compositions(self):
        names = ["native_linux_ktime_compare_v1", "native_linux_ktime_after_v1",
                 "native_linux_ktime_before_v1"]
        expected = [[name, 2, [1, 1], code, 0, 2, 0, 1]
                    for name, code in zip(names, (1, 5, 5), strict=True)]
        self.assertEqual(static.expected_records(self.order_contract), expected)
        self.assertEqual(static.checked_order_records(self.order_contract), expected)
        self.assertEqual(static.composition(self.order_contract),
                         {"roles": ["time64"], "exports": names, "objects": 1,
                          "records": 3, "relocations": 0, "export_count": 3, "metadata_bytes": 992})
        namespace = {"expected_records": static.expected_records,
                     "checked_jiffies_records": static.checked_jiffies_records, "re": static.re}
        original = ast.parse(complete_block(self.helper_raw.decode(), "composition"))
        exec(compile(original, "exact-ancestral-composition.pure-control", "exec"), namespace)
        contracts = list(self.contracts.values()) + [
            json.loads((ROOT / KTIME_ABI).read_bytes()),
            json.loads((ROOT / SCALARS_ABI).read_bytes())]
        self.assertEqual(len(contracts), 8)
        for contract in contracts:
            self.assertEqual(static.composition(contract), namespace["composition"](contract))
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])

    def test_order_contract_mutations_do_not_generalize_bool_admission(self):
        from linux_ktime_order_static_contract import OrderContractError
        original = self.order_contract
        variants = []
        for field, value in (("result_code", 1), ("result", "u64"), ("effect_mask", 8),
                             ("metadata_contract", True), ("parameter_codes", [True, 1]),
                             ("scalar_register_words", 3), ("canonical_result_values", [False, True]),
                             ("canonical_raw_returns", [0, 1, 2]), ("name", "foreign_bool_export")):
            changed = copy.deepcopy(original)
            changed["exports"][1][field] = value
            variants.append(changed)
        changed = copy.deepcopy(original)
        changed["exports"][0].update(result="bool", result_code=5, canonical_result_values=[0, 1])
        variants.append(changed)
        for key, value in (("source", "src/foreign_mixed.hepta"),
                           ("extra_field", 1), ("imports", [{"name": "foreign"}]),
                           ("export_count", 4)):
            changed = copy.deepcopy(original)
            changed[key] = value
            variants.append(changed)
        changed = copy.deepcopy(original)
        changed["exports"].reverse()
        variants.append(changed)
        changed = copy.deepcopy(original)
        changed["source_identity"]["sha256"] = "0" * 64
        variants.append(changed)
        for index, changed in enumerate(variants):
            with self.subTest(mutation=index), self.assertRaises((AssertionError, OrderContractError)):
                static.composition(changed)
        self.assertEqual(len(variants), 16)
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])

    def test_order_complete_bytes_and_canonical_paths_are_required(self):
        from linux_ktime_order_static_contract import PINS, OrderContractError
        with tempfile.TemporaryDirectory(prefix="order-byte-", dir=OUTPUT) as name:
            root = Path(name).resolve()
            reader = pure_order_byte_reader(self.order_helper_raw.decode(), root)
            for pin in PINS.values():
                path = root / pin["path"]
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes((ROOT / pin["path"]).read_bytes())
            expected = static.expected_records(self.order_contract)
            self.assertEqual(reader(self.order_contract), expected)
            for pin in PINS.values():
                path = root / pin["path"]
                raw = path.read_bytes()
                flipped = bytearray(raw)
                flipped[len(raw) // 2] ^= 1
                for bad in (raw + b"\n", raw[:-1], bytes(flipped)):
                    path.write_bytes(bad)
                    with self.assertRaises(OrderContractError):
                        reader(self.order_contract)
                    path.write_bytes(raw)
                path.unlink()
                with self.assertRaises(AssertionError):
                    reader(self.order_contract)
                path.symlink_to(ROOT / pin["path"])
                with self.assertRaises(AssertionError):
                    reader(self.order_contract)
                path.unlink()
                path.write_bytes(raw)
            self.assertEqual(reader(self.order_contract), expected)
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])

    def test_order_fixed_source_and_author_data_identities(self):
        from linux_ktime_order_static_contract import PINS
        for relative, pin in ORDER_SOURCE_PINS.items():
            path = ROOT / relative
            self.assertEqual(path.resolve(), path)
            self.assertTrue(path.is_file() and not path.is_symlink())
            raw = path.read_bytes()
            self.assertEqual({"bytes": len(raw), "sha256": static.sha(raw),
                              "git_blob": static.git_blob(raw),
                              "mode": stat.S_IMODE(path.stat().st_mode)}, pin)
        for pin in PINS.values():
            self.assertEqual({k: ORDER_SOURCE_PINS[pin["path"]][k]
                              for k in ("bytes", "sha256", "git_blob")},
                             {k: pin[k] for k in ("bytes", "sha256", "git_blob")})
        author = ast.parse((ROOT / "tools/author_linux_ktime_order_v1.py").read_text())
        found = [n.value for n in author.body if isinstance(n, ast.Assign)
                 and any(isinstance(t, ast.Name) and t.id == "PINS" for t in n.targets)]
        self.assertEqual(len(found), 1)
        self.assertEqual(ast.dump(found[0].func), ast.dump(ast.parse("json.loads", mode="eval").body))
        author_pins = json.loads(ast.literal_eval(found[0].args[0]))
        data = literal_assignment(self.order_native, "KTIME_ORDER_AUTHOR_DATA_PINS")
        self.assertEqual(len(data), 3)
        self.assertEqual(author_pins, {row["path"]: {key: row[key] for key in ("bytes", "sha256", "git_blob")}
                                      for row in data})
        self.assertTrue(all(row["mode"] == 0o644 for row in data))
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])

    def test_order_data_reader_leaves_all_old_components_untouched(self):
        with tempfile.TemporaryDirectory(prefix="order-empty-", dir=OUTPUT) as name:
            root = Path(name).resolve()
            reader = pure_order_data_reader(self.order_native, root)
            old = literal_assignment(self.native, "COMPONENTS")
            self.assertEqual(len(old), 8)
            for component in old:
                self.assertEqual(reader({"name": component}), set())
            self.assertEqual(list(root.rglob("*")), [])
            with self.assertRaises(AssertionError):
                reader({"name": "ktime_order"})
            self.assertEqual(pure_ktime_reader(self.order_native, root)({"name": "ktime_order"}), set())
            self.assertEqual(pure_scalar_data_reader(self.order_native, root)({"name": "ktime_order"}), set())
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])

    def test_order_data_reader_rejects_all_identity_and_path_changes(self):
        with tempfile.TemporaryDirectory(prefix="order-data-", dir=OUTPUT) as name:
            root = Path(name).resolve()
            reader = pure_order_data_reader(self.order_native, root)
            pins = literal_assignment(self.order_native, "KTIME_ORDER_AUTHOR_DATA_PINS")
            paths = []
            for pin in pins:
                path = root / pin["path"]
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes((ROOT / pin["path"]).read_bytes())
                path.chmod(pin["mode"])
                paths.append(path)
            self.assertEqual(reader({"name": "ktime_order"}), set(paths))
            for path in paths:
                raw = path.read_bytes()
                flipped = bytearray(raw)
                flipped[len(raw) // 2] ^= 1
                for bad in (raw + b"\n", raw[:-1], bytes(flipped)):
                    path.write_bytes(bad)
                    with self.assertRaises(AssertionError):
                        reader({"name": "ktime_order"})
                    path.write_bytes(raw)
                path.chmod(0o600)
                with self.assertRaises(AssertionError):
                    reader({"name": "ktime_order"})
                path.chmod(0o644)
                path.unlink()
                with self.assertRaises(AssertionError):
                    reader({"name": "ktime_order"})
                path.symlink_to(ROOT / path.relative_to(root))
                with self.assertRaises(AssertionError):
                    reader({"name": "ktime_order"})
                path.unlink()
                path.write_bytes(raw)
                path.chmod(0o644)
            self.assertEqual(reader({"name": "ktime_order"}), set(paths))
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])

    def test_order_source_closure_is_explicit_before_ast_walk(self):
        addition = "    paths.update(ktime_order_author_data_paths(subject))\n"
        current = complete_block(self.order_native, "source_paths")
        self.assertEqual(current.count(addition), 1)
        self.assertLess(current.index(addition), current.index("    pending = list(paths)"))
        self.assertEqual(current.replace(addition, "", 1), complete_block(self.native, "source_paths"))
        for name in ("ktime_author_data_paths", "ktime_scalars_author_data_paths", "locked_linux_paths"):
            self.assertEqual(complete_block(self.order_native, name), complete_block(self.native, name))
        imports = [n.module for n in ast.walk(ast.parse(self.order_helper_raw))
                   if isinstance(n, ast.ImportFrom)]
        self.assertEqual(imports.count("linux_ktime_order_static_contract"), 1)
        self.assertNotIn("linux_ktime_order_static_contract",
                         [n.module for n in ast.walk(ast.parse(self.helper_raw))
                          if isinstance(n, ast.ImportFrom)])
        adapter = (ROOT / "tests/linux_ktime_order_native_cases.py").read_text()
        names = {alias.name for n in ast.walk(ast.parse(adapter)) if isinstance(n, ast.Import)
                 for alias in n.names}
        self.assertEqual(names, {"linux_ktime_order_v1_cases", "linux_ktime_order_v1_reference"})
        self.assertEqual(set(all_inputs()), set(inputs()) | {ROOT / p for p in ORDER_SOURCE_PINS}
                         | {ROOT / ORDER_CONTROL_PARENT["path"]})
        self.assertEqual(len(inputs()), 49)
        self.assertGreater(len(all_inputs()), len(inputs()))
        for path in all_inputs():
            self.assertTrue(path.is_file() and not path.is_symlink())
        for name in ("ktime_order_author_data_paths",):
            tree = ast.parse(complete_block(self.order_native, name))
            calls = {n.func.id for n in ast.walk(tree) if isinstance(n, ast.Call)
                     and isinstance(n.func, ast.Name)}
            self.assertFalse(calls & {"compile", "exec", "eval", "__import__"})
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])

    def test_order_original_corpus_and_full_raw_word_observer(self):
        import linux_ktime_order_native_cases as order_cases
        subject = {"exports": self.order_contract["exports"], "cases": order_cases}
        observer = pure_order_observer(self.order_native)
        rows = observer["validate_cases"](subject)
        self.assertEqual(len(rows), 8475)
        self.assertEqual(observer["campaign_alignments"](subject), (0,))
        names = tuple(row["name"] for row in self.order_contract["exports"])
        self.assertEqual(tuple(order_cases.EXPORTS), names)
        counts = {name: 0 for name in names}
        returns = {name: set() for name in names}
        samples = {}
        compared = 0
        for case in rows:
            result, words = order_cases.expected(case)
            self.assertIs(type(result), int)
            self.assertEqual(words, case["args"])
            self.assertIsNone(case["output_index"])
            self.assertIs(type(case["args"]), tuple)
            observed = {"id": case["id"], "entry": case["entry"], "alignment": 0,
                        "result": result, "arguments": observer["encoded_arguments"](case["args"]),
                        "roots": []}
            compared += observer["validate_observation"](case, 0, observed, subject)
            counts[case["entry"]] += 1
            returns[case["entry"]].add(result)
            samples.setdefault(case["entry"], (case, observed))
            if result == (1 << 64) - 1:
                samples["negative_compare"] = (case, observed)
        self.assertEqual(counts, dict.fromkeys(names, 2825))
        self.assertEqual(returns[names[0]], {0, 1, (1 << 64) - 1})
        self.assertEqual(returns[names[1]], {0, 1})
        self.assertEqual(returns[names[2]], {0, 1})
        self.assertEqual(compared, 0)
        for name in names:
            case, observed = samples[name]
            for bad_value in (True, False, float(observed["result"]),
                              observed["result"] ^ (1 << 32), observed["result"] ^ (1 << 63)):
                bad = dict(observed, result=bad_value)
                with self.assertRaises(AssertionError):
                    observer["validate_observation"](case, 0, bad, subject)
            with self.assertRaises(AssertionError):
                observer["validate_observation"](case, 0, dict(observed, alignment=1), subject)
            with self.assertRaises(AssertionError):
                observer["validate_observation"](case, 0, dict(observed, roots=[{"index": 0}]), subject)
        case, observed = samples["negative_compare"]
        with self.assertRaises(AssertionError):
            observer["validate_observation"](case, 0, dict(observed, result=-1), subject)
        static.write_json(OUTPUT / "order-model-observer.json", {
            "scope": "pure model and synthetic recorder fields; zero subject calls",
            "vectors": len(rows), "calls_by_export_if_later_executed": counts,
            "observed_model_return_sets": {name: sorted(values) for name, values in returns.items()},
            "synthetic_observations_compared": len(rows), "buffer_bytes_compared": compared,
            "new_native_calls": 0, "new_library_loads": 0, "new_compilers": 0,
            "new_decoders": 0, "new_gate_calls": 0})
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])



class ThreeLeafIntegrationControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.current = restore_clock_native((ROOT / "tests/linux_time64_native.py").read_text())
        cls.helper = (ROOT / "tests/linux_time64_native_static.py").read_bytes()
        assert static.git_blob(cls.current.encode()) == THREE_NATIVE_GIT
        assert static.git_blob(cls.helper) == THREE_STATIC_GIT
        cls.functions = pure_three_leaf_functions(cls.current, ROOT)
        cls.subjects = {name: cls.functions["component"](name) for name in THREE_NAMES}

    def test_three_complete_inverse_and_all_45_methods_unchanged(self):
        ancestor = restore_three_leaf_native(self.current)
        self.assertEqual(static.git_blob(ancestor.encode()), THREE_ORDER_NATIVE_GIT)
        parent = ROOT / THREE_CONTROL_PARENT["path"]
        raw = parent.read_bytes()
        self.assertEqual({"bytes": len(raw), "sha256": static.sha(raw),
                          "git_blob": static.git_blob(raw),
                          "mode": stat.S_IMODE(parent.stat().st_mode)},
                         {key: THREE_CONTROL_PARENT[key] for key in
                          ("bytes", "sha256", "git_blob", "mode")})
        old_methods = complete_control_methods(raw.decode())
        new_methods = complete_control_methods(Path(__file__).read_text())
        self.assertEqual(len(old_methods), 45)
        self.assertEqual(new_methods, old_methods)
        for node in ast.parse(ancestor).body:
            if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name != "source_paths":
                self.assertEqual(complete_block(self.current, node.name),
                                 complete_block(ancestor, node.name))
        for needle in ('"ktime_set": "linux_ktime_set_v1"',
                       '"ktime_add_safe": "linux_ktime_add_safe_v1"',
                       '"ktime_delta": "linux_ktime_delta_v1"',
                       "    paths.update(ktime_delta_author_data_paths(subject))",
                       '"bytes": 12525'):
            self.assertIn(needle, self.current)
            with self.assertRaises(AssertionError):
                restore_three_leaf_native(self.current.replace(needle, needle + " ", 1))
        self.assertEqual(static.git_blob(self.helper), THREE_STATIC_GIT)
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])

    def test_actual_three_component_registry_and_corpus_modules(self):
        old = restore_three_leaf_native(self.current)
        self.assertEqual(literal_assignment(self.current, "COMPONENTS"),
                         literal_assignment(old, "COMPONENTS")
                         | {name: "linux_" + name + "_v1" for name in THREE_NAMES})
        self.assertEqual(literal_assignment(self.current, "CORPUS_MODULES"),
                         literal_assignment(old, "CORPUS_MODULES")
                         | {"ktime_set": ("linux_ktime_set_native_cases", "linux_ktime_set_native_cases"),
                            "ktime_delta": ("linux_ktime_delta_native_cases", "linux_ktime_delta_native_cases")})
        for name, subject in self.subjects.items():
            self.assertEqual(subject["name"], name)
            self.assertEqual(tuple(row["name"] for row in subject["exports"]), THREE_EXPORTS[name])
            self.assertEqual(tuple(subject["reference"].EXPORTS), THREE_EXPORTS[name])
            stem = "linux_" + name
            wanted = stem + "_v1_cases" if name == "ktime_add_safe" else stem + "_native_cases"
            self.assertEqual(subject["cases"].__name__, wanted)
        for name in ("component", "locked_linux_paths", "validate_cases", "loaded_exports",
                     "run_host", "verify_host", "inspect_object", "text_binding",
                     "measure_stack", "build", "verify_build"):
            self.assertEqual(complete_block(self.current, name), complete_block(old, name))
        self.assertIn("function.restype = ctypes.c_uint64", complete_block(self.current, "loaded_exports"))
        self.assertNotIn("ctypes.c_bool", self.current)

    def test_actual_three_ordinary_u64_metadata_and_refusals(self):
        for name, subject in self.subjects.items():
            contract = subject["contract"]
            names = list(THREE_EXPORTS[name])
            effect = 8 if name == "ktime_delta" else 0
            records = [[entry, 2, [1, 1], 1, effect, 2, 0, 1] for entry in names]
            self.assertEqual(self.functions["expected_records"](subject), records)
            self.assertEqual(static.expected_records(contract), records)
            self.assertEqual(static.composition(contract), {
                "roles": ["time64"], "exports": names, "objects": 1,
                "records": len(names), "relocations": 0, "export_count": len(names),
                "metadata_bytes": 672 if name == "ktime_delta" else 352})
            self.assertEqual((contract["buffers"], contract["state"], contract["imports"]), (0, 0, []))
            self.assertTrue(all(row["result"] == "u64" for row in contract["exports"]))
            variants = []
            for key, value in (("profile", "other"), ("imports", ["foreign"]),
                               ("import_count", 1), ("export_count", len(names) + 1)):
                bad = copy.deepcopy(contract); bad[key] = value; variants.append(bad)
            for key, value in (("scalar_register_words", 3), ("effect_mask", -1),
                               ("metadata_contract", 0), ("parameter_codes", [6, 6, 6, 6])):
                bad = copy.deepcopy(contract); bad["exports"][0][key] = value; variants.append(bad)
            bad = copy.deepcopy(contract)
            for row in bad["exports"]:
                row.update(result="bool", result_code=5, canonical_result_values=[0, 1])
            variants.append(bad)
            for index, bad in enumerate(variants):
                with self.subTest(component=name, mutation=index), self.assertRaises(AssertionError):
                    static.composition(bad)
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])

    def test_all_actual_source_pins_and_linux_lock_data_readers(self):
        for name, pin in THREE_SOURCE_PINS.items():
            path = ROOT / name
            self.assertEqual(path.resolve(), path)
            self.assertTrue(path.is_file() and not path.is_symlink())
            raw = path.read_bytes()
            self.assertEqual({"bytes": len(raw), "sha256": static.sha(raw),
                              "git_blob": static.git_blob(raw),
                              "mode": stat.S_IMODE(path.stat().st_mode)}, pin)
        for name, subject in self.subjects.items():
            lock_path = subject["abi"].with_name(subject["abi"].name.replace("-abi.json", "-linux-source-lock.json"))
            lock = json.loads(lock_path.read_bytes())
            expected = {lock_path} | {ROOT / row["local_path"] for row in lock["files"]}
            self.assertEqual(self.functions["locked_linux_paths"](subject), expected)
            self.assertEqual(lock["commit"], "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d")
            with tempfile.TemporaryDirectory(prefix=name + "-lock-", dir=OUTPUT) as folder:
                root = Path(folder).resolve()
                for path in expected:
                    target = root / path.relative_to(ROOT)
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(path.read_bytes())
                local = dict(subject, abi=root / subject["abi"].relative_to(ROOT))
                reader = pure_three_leaf_functions(self.current, root)["locked_linux_paths"]
                self.assertEqual(reader(local), {root / path.relative_to(ROOT) for path in expected})
                altered = dict(local, contract=copy.deepcopy(local["contract"]))
                altered["contract"]["linux_reference"]["commit"] = "0" * 40
                with self.assertRaises(AssertionError):
                    reader(altered)
                victim = root / lock["files"][0]["local_path"]
                raw = victim.read_bytes(); victim.write_bytes(raw + b"\n")
                with self.assertRaises(AssertionError):
                    reader(local)
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])

    def test_pair_four_and_delta_six_pins_equal_author_data(self):
        for name in THREE_NAMES:
            constant = ("KTIME_DELTA_AUTHOR_DATA_PINS" if name == "ktime_delta"
                        else "KTIME_SET_ADD_SAFE_AUTHOR_DATA_PINS")
            pins = literal_assignment(self.current, constant)
            author = three_author_pins(name)
            non_linux = [row for row in author if row.get("repository") != "torvalds/linux"]
            expected = {row["path"]: {key: row[key] for key in
                        ("path", "bytes", "sha256", "git_blob", "mode")} for row in non_linux}
            self.assertEqual({row["path"]: row for row in pins}, expected)
            self.assertEqual(len(pins), 6 if name == "ktime_delta" else 4)
            reader_name = ("ktime_delta_author_data_paths" if name == "ktime_delta"
                           else "ktime_set_add_safe_author_data_paths")
            self.assertEqual(self.functions[reader_name]({"name": name}),
                             {ROOT / row["path"] for row in pins})
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])

    def test_actual_data_readers_refuse_corruption_modes_and_paths(self):
        for reader_name, constant, selected in (
            ("ktime_set_add_safe_author_data_paths", "KTIME_SET_ADD_SAFE_AUTHOR_DATA_PINS",
             ("ktime_set", "ktime_add_safe")),
            ("ktime_delta_author_data_paths", "KTIME_DELTA_AUTHOR_DATA_PINS", ("ktime_delta",))):
            pins = literal_assignment(self.current, constant)
            with tempfile.TemporaryDirectory(prefix="three-data-", dir=OUTPUT) as folder:
                root = Path(folder).resolve()
                functions = pure_three_leaf_functions(self.current, root)
                reader = functions[reader_name]
                for name in literal_assignment(self.current, "COMPONENTS"):
                    if name not in selected:
                        self.assertEqual(reader({"name": name}), set())
                self.assertEqual(list(root.rglob("*")), [])
                paths = three_copy_pins(root, pins)
                for selected_name in selected:
                    self.assertEqual(reader({"name": selected_name}), set(paths))
                for path in paths:
                    raw = path.read_bytes()
                    flipped = bytearray(raw); flipped[len(raw) // 2] ^= 1
                    for bad in (raw + b"\n", raw[:-1], bytes(flipped)):
                        path.write_bytes(bad)
                        with self.assertRaises(AssertionError):
                            reader({"name": selected[0]})
                        path.write_bytes(raw)
                    path.chmod(0o600)
                    with self.assertRaises(AssertionError):
                        reader({"name": selected[0]})
                    path.chmod(0o644)
                    path.unlink()
                    with self.assertRaises(AssertionError):
                        reader({"name": selected[0]})
                    path.symlink_to(ROOT / path.relative_to(root))
                    with self.assertRaises(AssertionError):
                        reader({"name": selected[0]})
                    path.unlink(); path.write_bytes(raw); path.chmod(0o644)
                for replacement in ("/absolute", "../outside"):
                    wrong = copy.deepcopy(pins); wrong[0]["path"] = replacement
                    functions[constant] = wrong
                    with self.assertRaises(AssertionError):
                        reader({"name": selected[0]})
                functions[constant] = tuple(pins) + (pins[0],)
                with self.assertRaises(AssertionError):
                    reader({"name": selected[0]})
                functions[constant] = pins
                self.assertEqual(reader({"name": selected[0]}), set(paths))
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])

    def test_current_complete_source_discovery_and_static_boundaries(self):
        original = restore_three_leaf_native(self.current)
        whole = complete_block(self.current, "source_paths")
        for name in ("ktime_set_add_safe_author_data_paths", "ktime_delta_author_data_paths"):
            addition = "    paths.update(" + name + "(subject))\n"
            self.assertEqual(whole.count(addition), 1)
            self.assertLess(whole.index(addition), whole.index("    pending = list(paths)"))
            whole = whole.replace(addition, "", 1)
            tree = ast.parse(complete_block(self.current, name))
            calls = {node.func.id for node in ast.walk(tree)
                     if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
            self.assertFalse(calls & {"compile", "exec", "eval", "__import__"})
        self.assertEqual(whole, complete_block(original, "source_paths"))
        for name in ("ktime_author_data_paths", "ktime_scalars_author_data_paths",
                     "ktime_order_author_data_paths", "locked_linux_paths"):
            self.assertEqual(complete_block(self.current, name), complete_block(original, name))
        expected_inputs = set(all_inputs()) | {ROOT / name for name in THREE_SOURCE_PINS}
        expected_inputs |= {ROOT / THREE_CONTROL_PARENT["path"], ROOT / THREE_DOC}
        self.assertEqual(set(three_inputs()), expected_inputs)
        self.assertGreater(len(three_inputs()), len(all_inputs()))
        self.assertEqual(static.git_blob(self.helper), THREE_STATIC_GIT)
        self.assertEqual(check_gnu_link_command_contract(self.helper.decode())["recorded_argument_count"], 10)
        self.assertEqual(check_campaign_alignment_contract(self.current)["scalar_only"], [0])
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])

    def test_actual_set_component_preserves_original_corpus_and_full_words(self):
        import linux_ktime_set_v1_cases as original
        import linux_ktime_set_v1_reference as reference
        subject = self.subjects["ktime_set"]
        rows = self.functions["validate_cases"](subject)
        previous = original.selected_cases()
        self.assertEqual(len(rows), len(previous))
        self.assertEqual(self.functions["campaign_alignments"](subject), (0,))
        for old, current in zip(previous, rows, strict=True):
            self.assertEqual(current, {"id": old["id"], "entry": old["export"],
                                      "args": tuple(old["args"]), "output_index": None})
            self.assertEqual(subject["cases"].expected(current),
                             (reference.expected_words(*old["args"]), old["args"]))
        values = three_model_journal("ktime_set", subject, self.functions, rows)
        self.assertIn((1 << 64) - 1, values)
        limit = ((1 << 63) - 1) // 1000000000
        for arguments, wanted in (((limit, 0), (1 << 63) - 1),
                                  (((1 << 63), (1 << 64) - 1), (1 << 64) - 1),
                                  (((1 << 64) - 1, 1000000000), 0)):
            case = {"id": "set-literal", "entry": THREE_EXPORTS["ktime_set"][0],
                    "args": tuple(arguments), "output_index": None}
            self.assertEqual(subject["cases"].expected(case)[0], wanted)

    def test_actual_add_safe_component_preserves_corpus_and_signed_partition(self):
        import linux_ktime_add_safe_v1_cases as original
        import linux_ktime_add_safe_v1_reference as reference
        subject = self.subjects["ktime_add_safe"]
        rows = self.functions["validate_cases"](subject)
        self.assertEqual(rows, original.selected_cases())
        self.assertEqual(len(rows), 12033)
        self.assertEqual(self.functions["campaign_alignments"](subject), (0,))
        for case in rows:
            result, words = subject["cases"].expected(case)
            self.assertEqual(result, reference.oracle(case["entry"], case["args"]))
            self.assertEqual(words, case["args"])
        three_model_journal("ktime_add_safe", subject, self.functions, rows)
        entry = THREE_EXPORTS["ktime_add_safe"][0]
        h = 1 << 63
        for a, b, wanted in ((h, h, 0), (h, h + 1, 1), (0, h, h - 1)):
            case = {"id": entry + ":%016x:%016x" % (a, b), "entry": entry,
                    "args": [a, b], "output_index": None}
            self.assertEqual(subject["cases"].expected(case)[0], wanted)

    def test_actual_delta_3314_original_labels_repeats_and_raw_quotients(self):
        import linux_ktime_delta_v1_cases as original
        import linux_ktime_delta_v1_reference as reference
        subject = self.subjects["ktime_delta"]
        rows = self.functions["validate_cases"](subject)
        old_rows = original.cases()
        self.assertEqual(len(rows), 3314)
        self.assertEqual(len(old_rows), len(rows))
        self.assertEqual(self.functions["campaign_alignments"](subject), (0,))
        for old, current in zip(old_rows, rows, strict=True):
            self.assertEqual(current, {"id": old["id"], "category": old["category"],
                                      "entry": old["entry"], "args": tuple(old["arguments"]),
                                      "output_index": None})
            result, words = subject["cases"].expected(current)
            self.assertEqual(result, reference.expected(current["entry"], *current["args"]))
            self.assertEqual(result, old["expected"])
            self.assertEqual(words, tuple(old["arguments"]))
        keys = [(row["entry"], tuple(row["args"])) for row in rows]
        self.assertEqual(len(set(keys)), 3024)
        self.assertEqual(len(keys) - len(set(keys)), 290)
        values = three_model_journal("ktime_delta", subject, self.functions, rows)
        self.assertTrue(any(value >= 1 << 63 for value in values))
        for entry, divisor in zip(THREE_EXPORTS["ktime_delta"], (1000, 1000000), strict=True):
            case = {"id": "delta-negative-literal", "entry": entry,
                    "args": ((1 << 64) - divisor, 0), "output_index": None}
            self.assertEqual(subject["cases"].expected(case), ((1 << 64) - 1, case["args"]))

    def test_actual_scalar_observer_and_case_boundaries_are_not_lossy(self):
        from types import SimpleNamespace
        for name, subject in self.subjects.items():
            rows = self.functions["validate_cases"](subject)
            case = rows[len(rows) // 2]
            result, _ = subject["cases"].expected(case)
            observation = {"id": case["id"], "entry": case["entry"], "alignment": 0,
                           "result": result, "arguments": self.functions["encoded_arguments"](case["args"]),
                           "roots": []}
            self.assertEqual(self.functions["validate_observation"](case, 0, observation, subject), 0)
            for bad in (True, False, float(result), result ^ (1 << 32), result ^ (1 << 63), -1):
                with self.assertRaises(AssertionError):
                    self.functions["validate_observation"](case, 0, dict(observation, result=bad), subject)
            for changed in (dict(observation, alignment=1), dict(observation, roots=[{"index": 0}]),
                            dict(observation, arguments=self.functions["encoded_arguments"](
                                [case["args"][0] ^ (1 << 63), case["args"][1]]))):
                with self.assertRaises(AssertionError):
                    self.functions["validate_observation"](case, 0, changed, subject)
            for wrong_word in (True, False, -1, 1 << 64, 1.0, "1"):
                changed_rows = copy.deepcopy(rows)
                changed_rows[0]["args"] = [wrong_word, changed_rows[0]["args"][1]]
                changed_subject = dict(subject, cases=SimpleNamespace(selected_cases=lambda: changed_rows))
                with self.assertRaises(AssertionError):
                    self.functions["validate_cases"](changed_subject)
            changed_rows = copy.deepcopy(rows)
            changed_rows[0]["output_index"] = 0
            changed_subject = dict(subject, cases=SimpleNamespace(selected_cases=lambda: changed_rows))
            with self.assertRaises(AssertionError):
                self.functions["validate_cases"](changed_subject)
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])



class ClocksourceIntegrationControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.current = restore_cyc_native((ROOT / "tests/linux_time64_native.py").read_text())
        cls.helper = (ROOT / "tests/linux_time64_native_static.py").read_bytes()
        assert static.git_blob(cls.current.encode()) == CLOCK_NATIVE_GIT
        assert static.git_blob(cls.helper) == THREE_STATIC_GIT
        cls.ancestor = restore_clock_native(cls.current)
        cls.functions = pure_clock_functions(cls.current, ROOT)
        cls.subject = cls.functions["component"]("clocksource_delta")

    def test_clock_whole_inverse_and_55_retained_methods_plus_make_extension(self):
        self.assertEqual(static.git_blob(self.ancestor.encode()), THREE_NATIVE_GIT)
        parent = ROOT / CLOCK_CONTROL_PARENT["path"]
        raw = parent.read_bytes()
        self.assertEqual({"bytes": len(raw), "sha256": static.sha(raw),
                          "git_blob": static.git_blob(raw), "mode": stat.S_IMODE(parent.stat().st_mode)},
                         {key: CLOCK_CONTROL_PARENT[key] for key in ("bytes", "sha256", "git_blob", "mode")})
        source = Path(__file__).read_text()
        old, new = clock_control_methods(raw.decode()), clock_control_methods(source)
        self.assertEqual(set(old), set(new))
        changed = [key for key in old if old[key] != new[key]]
        self.assertEqual(changed, [("StaticAdmissionControls", "test_scalar_make_workflow_and_raw_word_campaign")])
        self.assertEqual(sum(old[key] == new[key] for key in old), 55)
        self.assertEqual(clock_control_methods(normalize_leaf_make_method(source)), old)
        for node in ast.parse(self.ancestor).body:
            if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name != "source_paths":
                self.assertEqual(complete_block(self.current, node.name), complete_block(self.ancestor, node.name))
        self.assertEqual(complete_block(self.current, "source_paths").replace(
            "    paths.update(clocksource_delta_author_data_paths(subject))\n", "", 1),
            complete_block(self.ancestor, "source_paths"))
        for needle in ('"clocksource_delta": "linux_clocksource_delta_v1"',
                       '"clocksource_delta": ("linux_clocksource_delta_native_cases", "linux_clocksource_delta_native_cases")',
                       "    paths.update(clocksource_delta_author_data_paths(subject))"):
            with self.assertRaises(AssertionError):
                restore_clock_native(self.current.replace(needle, needle + " ", 1))
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])

    def test_actual_clock_registry_and_all_three_prior_leaf_components(self):
        old_components = literal_assignment(self.ancestor, "COMPONENTS")
        old_corpora = literal_assignment(self.ancestor, "CORPUS_MODULES")
        self.assertEqual(literal_assignment(self.current, "COMPONENTS"),
                         old_components | {"clocksource_delta": "linux_clocksource_delta_v1"})
        self.assertEqual(literal_assignment(self.current, "CORPUS_MODULES"),
                         old_corpora | {"clocksource_delta": ("linux_clocksource_delta_native_cases",
                                                              "linux_clocksource_delta_native_cases")})
        self.assertEqual(len(old_components), 12)
        self.assertEqual(tuple(self.subject["reference"].EXPORTS), (CLOCK_EXPORT,))
        self.assertEqual(tuple(row["name"] for row in self.subject["exports"]), (CLOCK_EXPORT,))
        self.assertEqual(self.subject["cases"].__name__, "linux_clocksource_delta_native_cases")
        previous = pure_three_leaf_functions(self.ancestor, ROOT)
        for name in THREE_NAMES:
            before, after = previous["component"](name), self.functions["component"](name)
            for field in ("name", "stem", "source", "abi", "contract", "exports"):
                self.assertEqual(before[field], after[field])
            self.assertIs(before["cases"], after["cases"])
            self.assertIs(before["reference"], after["reference"])
            self.assertEqual(self.functions["expected_records"](after), previous["expected_records"](before))
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])

    def test_actual_clock_four_u64_metadata_and_refusals(self):
        contract = self.subject["contract"]
        records = [[CLOCK_EXPORT, 2, [1, 1, 1, 1], 1, 0, 4, 0, 1]]
        self.assertEqual(self.functions["expected_records"](self.subject), records)
        self.assertEqual(static.expected_records(contract), records)
        self.assertEqual(static.composition(contract), {
            "roles": ["time64"], "exports": [CLOCK_EXPORT], "objects": 1,
            "records": 1, "relocations": 0, "export_count": 1, "metadata_bytes": 352})
        self.assertEqual((contract["buffers"], contract["state"], contract["imports"]), (0, 0, []))
        self.assertEqual(contract["exports"][0]["result"], "u64")
        variants = []
        for key, value in (("profile", "other"), ("imports", ["foreign"]),
                           ("import_count", 1), ("export_count", 2)):
            bad = copy.deepcopy(contract); bad[key] = value; variants.append(bad)
        for key, value in (("scalar_register_words", 3), ("effect_mask", -1),
                           ("metadata_contract", 0), ("parameter_codes", [6, 6, 6, 6])):
            bad = copy.deepcopy(contract); bad["exports"][0][key] = value; variants.append(bad)
        bad = copy.deepcopy(contract)
        bad["exports"][0].update(result="bool", result_code=5, canonical_result_values=[0, 1])
        variants.append(bad)
        for index, bad in enumerate(variants):
            with self.subTest(mutation=index), self.assertRaises(AssertionError):
                static.composition(bad)
        self.assertEqual(static.git_blob(self.helper), THREE_STATIC_GIT)


    def test_actual_clock_full_source_and_locked_linux_files(self):
        for relative, pin in CLOCK_SOURCE_PINS.items():
            path = ROOT / relative
            self.assertTrue(path.resolve() == path and path.is_file() and not path.is_symlink())
            raw = path.read_bytes()
            self.assertEqual({"bytes": len(raw), "sha256": static.sha(raw),
                              "git_blob": static.git_blob(raw),
                              "mode": stat.S_IMODE(path.stat().st_mode)}, pin)
        lock_path = self.subject["abi"].with_name(
            self.subject["abi"].name.replace("-abi.json", "-linux-source-lock.json"))
        lock = json.loads(lock_path.read_bytes())
        expected = {lock_path} | {ROOT / row["local_path"] for row in lock["files"]}
        self.assertEqual(len(lock["files"]), 8)
        self.assertEqual(self.functions["locked_linux_paths"](self.subject), expected)
        self.assertEqual(lock["commit"], "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d")
        with tempfile.TemporaryDirectory(prefix="clock-linux-", dir=OUTPUT) as folder:
            root = Path(folder).resolve()
            for path in expected:
                target = root / path.relative_to(ROOT)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(path.read_bytes())
            local = dict(self.subject, abi=root / self.subject["abi"].relative_to(ROOT))
            reader = pure_clock_functions(self.current, root)["locked_linux_paths"]
            self.assertEqual(reader(local), {root / path.relative_to(ROOT) for path in expected})
            changed = dict(local, contract=copy.deepcopy(local["contract"]))
            changed["contract"]["linux_reference"]["commit"] = "0" * 40
            with self.assertRaises(AssertionError):
                reader(changed)
            victim = root / lock["files"][0]["local_path"]
            raw = victim.read_bytes(); victim.write_bytes(raw + b"\n")
            with self.assertRaises(AssertionError):
                reader(local)
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])

    def test_actual_clock_author_pins_and_four_file_scope(self):
        pins = literal_assignment(self.current, "KTIME_SET_ADD_SAFE_AUTHOR_DATA_PINS")
        author = three_author_pins("clocksource_delta")
        self.assertEqual(len(author), 12)
        non_linux = [row for row in author if row.get("repository") != "torvalds/linux"]
        expected = {row["path"]: {key: row[key] for key in
                    ("path", "bytes", "sha256", "git_blob", "mode")} for row in non_linux}
        self.assertEqual({row["path"]: row for row in pins}, expected)
        self.assertEqual(len(pins), 4)
        reader = self.functions["clocksource_delta_author_data_paths"]
        self.assertEqual(reader({"name": "clocksource_delta"}), {ROOT / row["path"] for row in pins})
        with tempfile.TemporaryDirectory(prefix="clock-empty-", dir=OUTPUT) as folder:
            root = Path(folder).resolve()
            current = pure_clock_functions(self.current, root)["clocksource_delta_author_data_paths"]
            for name in literal_assignment(self.ancestor, "COMPONENTS"):
                self.assertEqual(current({"name": name}), set())
            self.assertEqual(list(root.rglob("*")), [])
        node = ast.parse(complete_block(self.current, "clocksource_delta_author_data_paths"))
        calls = {item.func.id for item in ast.walk(node)
                 if isinstance(item, ast.Call) and isinstance(item.func, ast.Name)}
        self.assertFalse(calls & {"compile", "exec", "eval", "__import__"})
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])

    def test_actual_clock_data_reader_refuses_all_identity_and_path_changes(self):
        pins = literal_assignment(self.current, "KTIME_SET_ADD_SAFE_AUTHOR_DATA_PINS")
        with tempfile.TemporaryDirectory(prefix="clock-data-", dir=OUTPUT) as folder:
            root = Path(folder).resolve()
            functions = pure_clock_functions(self.current, root)
            reader = functions["clocksource_delta_author_data_paths"]
            paths = three_copy_pins(root, pins)
            self.assertEqual(reader({"name": "clocksource_delta"}), set(paths))
            for path in paths:
                raw = path.read_bytes()
                flipped = bytearray(raw); flipped[len(raw) // 2] ^= 1
                for bad in (raw + b"\n", raw[:-1], bytes(flipped)):
                    path.write_bytes(bad)
                    with self.assertRaises(AssertionError):
                        reader({"name": "clocksource_delta"})
                    path.write_bytes(raw)
                path.chmod(0o600)
                with self.assertRaises(AssertionError):
                    reader({"name": "clocksource_delta"})
                path.chmod(0o644); path.unlink()
                with self.assertRaises(AssertionError):
                    reader({"name": "clocksource_delta"})
                path.symlink_to(ROOT / path.relative_to(root))
                with self.assertRaises(AssertionError):
                    reader({"name": "clocksource_delta"})
                path.unlink(); path.write_bytes(raw); path.chmod(0o644)
            for replacement in ("/absolute", "../outside"):
                wrong = copy.deepcopy(pins); wrong[0]["path"] = replacement
                functions["KTIME_SET_ADD_SAFE_AUTHOR_DATA_PINS"] = wrong
                with self.assertRaises(AssertionError):
                    reader({"name": "clocksource_delta"})
            functions["KTIME_SET_ADD_SAFE_AUTHOR_DATA_PINS"] = tuple(pins) + (pins[0],)
            with self.assertRaises(AssertionError):
                reader({"name": "clocksource_delta"})
            functions["KTIME_SET_ADD_SAFE_AUTHOR_DATA_PINS"] = pins
            self.assertEqual(reader({"name": "clocksource_delta"}), set(paths))
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])


    def test_actual_clock_source_discovery_and_machine_boundaries(self):
        whole = complete_block(self.current, "source_paths")
        addition = "    paths.update(clocksource_delta_author_data_paths(subject))\n"
        self.assertEqual(whole.count(addition), 1)
        self.assertLess(whole.index(addition), whole.index("    pending = list(paths)"))
        self.assertEqual(whole.replace(addition, "", 1), complete_block(self.ancestor, "source_paths"))
        for name in ("component", "locked_linux_paths", "loaded_exports", "run_host", "verify_host",
                     "inspect_object", "text_binding", "measure_stack", "build", "verify_build",
                     "ktime_author_data_paths", "ktime_scalars_author_data_paths",
                     "ktime_order_author_data_paths", "ktime_set_add_safe_author_data_paths",
                     "ktime_delta_author_data_paths"):
            self.assertEqual(complete_block(self.current, name), complete_block(self.ancestor, name))
        self.assertIn("function.restype = ctypes.c_uint64", complete_block(self.current, "loaded_exports"))
        self.assertNotIn("ctypes.c_bool", self.current)
        self.assertEqual(static.git_blob(self.helper), THREE_STATIC_GIT)
        self.assertEqual(check_gnu_link_command_contract(self.helper.decode())["recorded_argument_count"], 10)
        self.assertEqual(check_campaign_alignment_contract(self.current)["scalar_only"], [0])
        self.assertEqual(set(clock_inputs()), set(three_inputs()) | {ROOT / n for n in CLOCK_SOURCE_PINS}
                         | {ROOT / n for n in CLOCK_LAUNCHER_PINS}
                         | {ROOT / CLOCK_LAUNCHER, ROOT / CLOCK_CONTROL_PARENT["path"], ROOT / CLOCK_DOC})
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])

    def test_actual_clock_original_19900_rows_and_full_word_model_journal(self):
        import linux_clocksource_delta_v1_cases as original
        import linux_clocksource_delta_v1_reference as reference
        rows = self.functions["validate_cases"](self.subject)
        self.assertEqual(rows, original.selected_cases())
        self.assertEqual(len(rows), 19900)
        self.assertEqual(len({row["id"] for row in rows}), 19900)
        self.assertEqual(len({tuple(row["args"]) for row in rows}), 19900)
        self.assertEqual({row["category"] for row in rows},
                         {"full-word-edges", "mask-limit-wrap-boundary", "deterministic-wide-words"})
        self.assertTrue(all(row["entry"] == CLOCK_EXPORT and row["output_index"] is None
                            and len(row["args"]) == 4 for row in rows))
        self.assertEqual(self.functions["campaign_alignments"](self.subject), (0,))
        values = clock_model_journal(self.subject, self.functions, rows)
        maximum, sign = (1 << 64) - 1, 1 << 63
        self.assertTrue({0, 1, sign, maximum} <= values)
        goldens = (
            ((0, 0, maximum, maximum), 0),
            ((0, 1, maximum, maximum), maximum),
            ((0, 1, maximum, maximum - 1), 0),
            ((maximum, 0, maximum, maximum), maximum),
            ((sign, 0, maximum, sign), sign),
            ((sign, 0, maximum, sign - 1), 0),
            ((0, sign, maximum, sign), sign),
            ((123, 456, 0, 0), 0),
            ((11, 0, 10, 10), 10),
            ((11, 0, 10, 9), 0),
            ((1, maximum, maximum, 2), 2),
            ((1, maximum, maximum, 1), 0),
        )
        for args, wanted in goldens:
            case = {"id": "literal", "entry": CLOCK_EXPORT, "args": list(args), "output_index": None}
            self.assertEqual(self.subject["cases"].expected(case), (wanted, list(args)))
            self.assertEqual(reference.expected(case), (wanted, list(args)))
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])

    def test_actual_clock_observer_rejects_lossy_words_and_changed_arguments(self):
        from types import SimpleNamespace
        rows = self.functions["validate_cases"](self.subject)
        case = next(row for row in rows if row["args"] == [0, 1, (1 << 64) - 1, (1 << 64) - 1])
        result, _ = self.subject["cases"].expected(case)
        observation = {"id": case["id"], "entry": case["entry"], "alignment": 0, "result": result,
                       "arguments": self.functions["encoded_arguments"](case["args"]), "roots": []}
        self.assertEqual(result, (1 << 64) - 1)
        self.assertEqual(self.functions["validate_observation"](case, 0, observation, self.subject), 0)
        for bad in (True, False, float(result), result & ((1 << 32) - 1), result ^ (1 << 63), -1):
            with self.assertRaises(AssertionError):
                self.functions["validate_observation"](case, 0, dict(observation, result=bad), self.subject)
        for index in range(4):
            args = list(case["args"]); args[index] ^= 1 << 63
            bad = dict(observation, arguments=self.functions["encoded_arguments"](args))
            with self.assertRaises(AssertionError):
                self.functions["validate_observation"](case, 0, bad, self.subject)
            for wrong in (True, False, -1, 1 << 64, 1.0, "1"):
                changed = copy.deepcopy(rows[:1]); changed[0]["args"][index] = wrong
                subject = dict(self.subject, cases=SimpleNamespace(selected_cases=lambda: changed))
                with self.assertRaises(AssertionError):
                    self.functions["validate_cases"](subject)
        for changed in (dict(observation, alignment=1), dict(observation, roots=[{"index": 0}])):
            with self.assertRaises(AssertionError):
                self.functions["validate_observation"](case, 0, changed, self.subject)
        for index in range(4):
            changed = copy.deepcopy(rows[:1]); changed[0]["output_index"] = index
            subject = dict(self.subject, cases=SimpleNamespace(selected_cases=lambda: changed))
            with self.assertRaises(AssertionError):
                self.functions["validate_cases"](subject)
        source = (ROOT / "tests/linux_clocksource_delta_native_cases.py").read_text()
        tree = ast.parse(source)
        imports = [alias.name for node in tree.body if isinstance(node, ast.Import) for alias in node.names]
        self.assertEqual(imports, ["linux_clocksource_delta_v1_cases", "linux_clocksource_delta_v1_reference"])
        self.assertEqual(complete_block(source, "selected_cases").splitlines()[-1],
                         "    return source_cases.selected_cases()")
        self.assertEqual(complete_block(source, "expected").splitlines()[-1], "    return reference.expected(case)")
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])


    def test_five_branch_source_entry_pins_and_fixed_staging(self):
        path = ROOT / CLOCK_LAUNCHER
        raw = path.read_bytes()
        self.assertEqual({"bytes": len(raw), "sha256": static.sha(raw),
                          "git_blob": static.git_blob(raw), "mode": stat.S_IMODE(path.stat().st_mode)},
                         CLOCK_LAUNCHER_PIN)
        source = raw.decode()
        self.assertEqual(literal_assignment(source, "COMPONENTS"), CLOCK_LAUNCHER_COMPONENTS)
        self.assertEqual(literal_assignment(source, "SOURCE_PIN_TABLE"), CLOCK_LAUNCHER_PINS)
        self.assertEqual(set(CLOCK_LAUNCHER_COMPONENTS), set(CLOCK_COMPONENTS))
        self.assertEqual(len(CLOCK_LAUNCHER_PINS), 80)
        self.assertEqual(sum(row["expected_tests"] for row in CLOCK_LAUNCHER_COMPONENTS.values()), 82)
        self.assertEqual(sum(row["expected_vectors"] for row in CLOCK_LAUNCHER_COMPONENTS.values()), 53220)
        self.assertEqual({name: len(row["input_paths"]) for name, row in CLOCK_LAUNCHER_COMPONENTS.items()},
                         {"ktime_order": 17, "ktime_set": 25, "ktime_add_safe": 24,
                          "ktime_delta": 28, "clocksource_delta": 21})
        main = complete_block(source, "main")
        self.assertIn('parser.add_argument("--component", required=True, choices=tuple(COMPONENTS))', main)
        self.assertIn('parser.add_argument("--output", type=Path, required=True)', main)
        self.assertIn('sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode', main)
        self.assertIn('if sys.flags.optimize or not __debug__:', main)
        self.assertIn('sys.pycache_prefix = str(output / "unused-bytecode")', main)
        run = complete_block(source, "run_controls")
        self.assertIn('sys.path[:0] = [str(stage / "tests"), str(stage / "tools")]', run)
        self.assertIn('os.environ["TMPDIR"] = str(output / "temporary")', run)
        self.assertIn('config["evidence_env"]', run)
        self.assertIn('evidence_namespace.get("CORPUS_OBSERVATIONS", [])', run)
        self.assertIn('and not forbidden and not refused', run)
        functions = pure_leaf_entry_filesystem(source)
        with tempfile.TemporaryDirectory(prefix="leaf-stages-", dir=OUTPUT) as folder:
            base = Path(folder).resolve()
            for name, config in CLOCK_LAUNCHER_COMPONENTS.items():
                pins = {relative: CLOCK_LAUNCHER_PINS[relative] for relative in config["input_paths"]}
                before, buffers = functions["read_inputs"](ROOT, pins)
                stage = base / name
                staged = functions["copy_stage"](ROOT, stage, before, buffers, pins)
                self.assertEqual(functions["inventory"](stage, pins), set(pins))
                for relative, row in staged.items():
                    self.assertEqual({key: row[key] for key in ("bytes", "sha256", "git_blob", "mode")},
                                     pins[relative])
                for test_path, class_name, count in config["tests"]:
                    self.assertEqual(len(functions["exact_tests"](buffers[test_path], class_name, count)), count)
                self.assertEqual(functions["require_root_output"](ROOT, base / (name + "-fresh")),
                                 (ROOT, base / (name + "-fresh")))
            config = CLOCK_LAUNCHER_COMPONENTS["clocksource_delta"]
            pins = {relative: CLOCK_LAUNCHER_PINS[relative] for relative in config["input_paths"]}
            stage = base / "clocksource_delta"
            victim = stage / "src/linux_clocksource_delta_v1.hepta"
            original = victim.read_bytes()
            victim.write_bytes(original + b"\n")
            with self.assertRaises(ValueError):
                functions["read_inputs"](stage, pins)
            victim.write_bytes(original); victim.chmod(0o600)
            with self.assertRaises(ValueError):
                functions["read_inputs"](stage, pins)
            victim.chmod(0o644)
            extra = stage / "unexpected"
            extra.write_bytes(b"unexpected")
            with self.assertRaises(ValueError):
                functions["inventory"](stage, pins)
            extra.unlink()
            for bad in (Path("relative"), ROOT / "inside", stage, ROOT.parent):
                with self.assertRaises(ValueError):
                    functions["require_root_output"](ROOT, bad)
            self.assertEqual(set(functions["read_inputs"](stage, pins)[0]), set(pins))
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])



# Current cyc2ns integration: explicit whole-byte ancestors, never module swaps.
CYC_NATIVE_GIT = "328be69a6e34b6276e28ba2d1a66ec0c5802027d"
CYC_NATIVE_PARENT_GIT = "115c9e277ea5955e5e4f543a229530b25d4eaf03"
CYC_MAKE_GIT = "5d4fd3c08dc2e48a0f43059fed704ee3638d444c"
CYC_MAKE_PARENT_GIT = "19f84818ebaa14ba5fd601401586d38c593c4537"
CYC_WORKFLOW_GIT = "6f439a6df904dd7a2386d8a903e71e55ab286692"
CYC_WORKFLOW_PARENT_GIT = "378b5e6119487264d04d50595a24b68ce3c7b152"
CYC_LAUNCHER_GIT = "fdfde2d6fc8e92747f6c42cce2e28fd5ca59e8b0"
CYC_LAUNCHER = "tools/run_linux_ktime_leaf_checks.py"
CYC_LAUNCHER_PARENT_GIT = "baf569e575161952e38e735730232a0d6ce7fa91"
CYC_CONTROL_PARENT = "tests/fixtures/linux_clocksource_cyc2ns_native_integration/test_linux_time64_native_static.clockdelta.py.txt"
CYC_CONTROL_PARENT_GIT = "eefe92b06d78921e995a3e2477f5d68fdb7eb72f"
CYC_DOC = "docs/native-linux-clocksource-cyc2ns-v1-integration.md"
CYC_COMPONENT = "clocksource_cyc2ns"
CYC_EXPORT = "native_linux_clocksource_cyc2ns_v1"
CYC_NATIVE_EDITS = json.loads(r'''[
  {
    "old": "    \"clocksource_delta\": \"linux_clocksource_delta_v1\",\n",
    "new": "    \"clocksource_delta\": \"linux_clocksource_delta_v1\",\n    \"clocksource_cyc2ns\": \"linux_clocksource_cyc2ns_v1\",\n"
  },
  {
    "old": "    \"clocksource_delta\": (\"linux_clocksource_delta_native_cases\", \"linux_clocksource_delta_native_cases\"),\n",
    "new": "    \"clocksource_delta\": (\"linux_clocksource_delta_native_cases\", \"linux_clocksource_delta_native_cases\"),\n    \"clocksource_cyc2ns\": (\"linux_clocksource_cyc2ns_native_cases\", \"linux_clocksource_cyc2ns_v1_reference\"),\n"
  },
  {
    "old": "    paths.update(clocksource_delta_author_data_paths(subject))\n",
    "new": "    paths.update(clocksource_delta_author_data_paths(subject))\n    if subject[\"name\"] == \"clocksource_cyc2ns\":\n        paths.update(subject[\"cases\"].author_data_paths(ROOT, component=subject[\"name\"]))\n"
  },
  {
    "old": "def campaign_alignments(subject):\n    return ALIGNMENTS",
    "new": "def campaign_alignments(subject):\n    if subject.get(\"name\") == \"clocksource_cyc2ns\":\n        return (0, 1, 2, 3, 4, 5, 6, 7)\n    return ALIGNMENTS"
  }
]''')
CYC_MAKE_EDITS = json.loads(r'''[
  {
    "old": ".PHONY: test-linux-time64-ktime_order-source test-linux-time64-ktime_set-source test-linux-time64-ktime_add_safe-source test-linux-time64-ktime_delta-source test-linux-time64-clocksource_delta-source",
    "new": ".PHONY: test-linux-time64-ktime_order-source test-linux-time64-ktime_set-source test-linux-time64-ktime_add_safe-source test-linux-time64-ktime_delta-source test-linux-time64-clocksource_delta-source test-linux-time64-clocksource_cyc2ns-source"
  },
  {
    "old": "build-linux-time64-native:\n",
    "new": "test-linux-time64-clocksource_cyc2ns-source:\n\t$(call time64_alias_logged,clocksource-cyc2ns-source,tools/run_linux_ktime_leaf_checks.py --component clocksource_cyc2ns --output \"$(TIME64_NATIVE_WORK)/clocksource-cyc2ns-source\")\n\nbuild-linux-time64-native:\n"
  }
]''')
CYC_WORKFLOW_EDITS = json.loads(r'''[
  {
    "old": "      - 'tests/fixtures/linux_clocksource_delta_native_integration/**'\n",
    "new": "      - 'tests/fixtures/linux_clocksource_delta_native_integration/**'\n      - 'tests/linux_reference/clocksource_cyc2ns_locked/**'\n      - 'tests/fixtures/linux_clocksource_cyc2ns_native_integration/**'\n",
    "count": 2
  },
  {
    "old": "component: [values, arithmetic, timeval, calendar, predicates, jiffies, ktime, ktime_scalars, ktime_order, ktime_set, ktime_add_safe, ktime_delta, clocksource_delta]",
    "new": "component: [values, arithmetic, timeval, calendar, predicates, jiffies, ktime, ktime_scalars, ktime_order, ktime_set, ktime_add_safe, ktime_delta, clocksource_delta, clocksource_cyc2ns]"
  }
]''')
CYC_LAUNCHER_EDITS = json.loads(r'''[
  {
    "old": "\n}\nSOURCE_PIN_TABLE = {",
    "new": ",\n  \"clocksource_cyc2ns\": {\n    \"tests\": [\n      [\n        \"tests/test_linux_clocksource_cyc2ns_v1.py\",\n        \"ClocksourceCyc2nsTests\",\n        14\n      ]\n    ],\n    \"expected_vectors\": 4964,\n    \"text_module\": \"linux_clocksource_cyc2ns_v1_text\",\n    \"evidence_env\": \"\",\n    \"evidence_kind\": \"EVIDENCE\",\n    \"input_paths\": [\n      \"compatibility/hia-link-disjoint-toolchain-lock.json\",\n      \"compatibility/native-linux-clocksource-cyc2ns-v1-abi.json\",\n      \"compatibility/native-linux-clocksource-cyc2ns-v1-linux-source-lock.json\",\n      \"docs/native-linux-clocksource-cyc2ns-v1.md\",\n      \"src/linux_clocksource_cyc2ns_v1.hepta\",\n      \"src/linux_time64_values_v1.hepta\",\n      \"tests/fixtures/linux_ktime_units_v1/generate_hia_selfhost.py.txt\",\n      \"tests/fixtures/linux_ktime_units_v1/hia_selfhost_signed.py.txt\",\n      \"tests/linux_clocksource_cyc2ns_v1_cases.py\",\n      \"tests/linux_clocksource_cyc2ns_v1_reference.py\",\n      \"tests/linux_clocksource_cyc2ns_v1_text.py\",\n      \"tests/linux_clocksource_delta_v1_text.py\",\n      \"tests/linux_reference/clocksource_cyc2ns_locked/include/linux/clocksource.h\",\n      \"tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_units_locked/include/linux/types.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h\",\n      \"tests/test_linux_clocksource_cyc2ns_v1.py\",\n      \"tools/author_linux_clocksource_cyc2ns_v1.py\"\n    ],\n    \"expected_tests\": 14,\n    \"source_commit\": \"f955b63efb95b891090e258785383ce2fcad6728\"\n  }\n}\nSOURCE_PIN_TABLE = {"
  },
  {
    "old": "\n}\n\n\ndef under",
    "new": ",\n  \"compatibility/native-linux-clocksource-cyc2ns-v1-abi.json\": {\n    \"bytes\": 2973,\n    \"mode\": 420,\n    \"sha256\": \"bed9b165a1c7ca5e3105d56f7239d6a3ddb829426d9e7e2d09b589cdce4a4150\",\n    \"git_blob\": \"bb6b38d8b9ecb3ebb8f195247ce8ba5a63d53500\"\n  },\n  \"compatibility/native-linux-clocksource-cyc2ns-v1-linux-source-lock.json\": {\n    \"bytes\": 5298,\n    \"mode\": 420,\n    \"sha256\": \"343a88812d559157e098a84ea0af85ebce3179e8f7f2ab6db3786bdce74cb14c\",\n    \"git_blob\": \"9de6dd9520106f10184076fedc438be8d8f197f5\"\n  },\n  \"docs/native-linux-clocksource-cyc2ns-v1.md\": {\n    \"bytes\": 7006,\n    \"mode\": 420,\n    \"sha256\": \"2c706f54639f1af80ccc184c8e31cf58e9e621b1b1cd6f1fe68873a164796bd7\",\n    \"git_blob\": \"553bdbd844eff25d49d9981e1c745eb745a3ea1e\"\n  },\n  \"src/linux_clocksource_cyc2ns_v1.hepta\": {\n    \"bytes\": 3211,\n    \"mode\": 420,\n    \"sha256\": \"9bf22d6e01e0fc6b70f6c8f1b9ef84989212a9b5bf7f1dcdcce7cd652bfdaec6\",\n    \"git_blob\": \"e750186f18bfbd4c9b5db7e8a6991291c17f4e3e\"\n  },\n  \"tests/linux_clocksource_cyc2ns_v1_cases.py\": {\n    \"bytes\": 2777,\n    \"mode\": 420,\n    \"sha256\": \"91b257542cd6a6571185f8399fb39f9c871837acee6b4a70146d98c7b5bad6b9\",\n    \"git_blob\": \"ac782f53bba52ea87aa9e17e00136189eead2cd7\"\n  },\n  \"tests/linux_clocksource_cyc2ns_v1_reference.py\": {\n    \"bytes\": 1494,\n    \"mode\": 420,\n    \"sha256\": \"c44ada1071d18ce5e3ef03c1dd4abb05eced3a742fda0ab2cbf3f432cd8aa531\",\n    \"git_blob\": \"2b2b75b8ad445206f80c24199ac2b85fd0a4c5c3\"\n  },\n  \"tests/linux_clocksource_cyc2ns_v1_text.py\": {\n    \"bytes\": 13476,\n    \"mode\": 420,\n    \"sha256\": \"11197b8afd8f6808f70814048968fc4f294ba4065e7e9ae6c8af6434395cc5c3\",\n    \"git_blob\": \"eb5c47d4fda3972517bf62c676fcf30f2bc0f705\"\n  },\n  \"tests/linux_reference/clocksource_cyc2ns_locked/include/linux/clocksource.h\": {\n    \"bytes\": 11900,\n    \"mode\": 420,\n    \"sha256\": \"1ee6bfd650f9a7daa0fd566336860a525338046eb9ffa46ebc5762dbf8ce4d97\",\n    \"git_blob\": \"283d7297aa79bf48aafa4c21b3b178f491963c56\"\n  },\n  \"tests/test_linux_clocksource_cyc2ns_v1.py\": {\n    \"bytes\": 27543,\n    \"mode\": 420,\n    \"sha256\": \"5903ad759cebc5779eee29d791b295cec3b366c4c2b49075933693b18583b021\",\n    \"git_blob\": \"1a2b99a94760fa942e415792258f988a723835a7\"\n  },\n  \"tools/author_linux_clocksource_cyc2ns_v1.py\": {\n    \"bytes\": 19766,\n    \"mode\": 420,\n    \"sha256\": \"d7533a149f8b116c2a5ad5242c13557c2c4fedcc52c8a64e99e5f4c382f647c4\",\n    \"git_blob\": \"b97fa4f9c8b64f8576873ed9db19149e17f481ba\"\n  }\n}\n\n\ndef under"
  },
  {
    "old": "\"output\": str(output), \"published_commit\": SOURCE_COMMIT, \"component\": component,",
    "new": "\"output\": str(output), \"published_commit\": config.get(\"source_commit\", SOURCE_COMMIT), \"component\": component,"
  },
  {
    "old": "\"component\": args.component, \"source_snapshot\": SOURCE_COMMIT,",
    "new": "\"component\": args.component, \"source_snapshot\": COMPONENTS[args.component].get(\"source_commit\", SOURCE_COMMIT),"
  }
]''')
CYC_SOURCE_PINS = json.loads(r'''{
  "compatibility/hia-link-disjoint-toolchain-lock.json": {
    "bytes": 4436,
    "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04",
    "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f",
    "mode": 420
  },
  "compatibility/native-linux-clocksource-cyc2ns-v1-abi.json": {
    "bytes": 2973,
    "sha256": "bed9b165a1c7ca5e3105d56f7239d6a3ddb829426d9e7e2d09b589cdce4a4150",
    "git_blob": "bb6b38d8b9ecb3ebb8f195247ce8ba5a63d53500",
    "mode": 420
  },
  "compatibility/native-linux-clocksource-cyc2ns-v1-linux-source-lock.json": {
    "bytes": 5298,
    "sha256": "343a88812d559157e098a84ea0af85ebce3179e8f7f2ab6db3786bdce74cb14c",
    "git_blob": "9de6dd9520106f10184076fedc438be8d8f197f5",
    "mode": 420
  },
  "docs/native-linux-clocksource-cyc2ns-v1.md": {
    "bytes": 7006,
    "sha256": "2c706f54639f1af80ccc184c8e31cf58e9e621b1b1cd6f1fe68873a164796bd7",
    "git_blob": "553bdbd844eff25d49d9981e1c745eb745a3ea1e",
    "mode": 420
  },
  "src/linux_clocksource_cyc2ns_v1.hepta": {
    "bytes": 3211,
    "sha256": "9bf22d6e01e0fc6b70f6c8f1b9ef84989212a9b5bf7f1dcdcce7cd652bfdaec6",
    "git_blob": "e750186f18bfbd4c9b5db7e8a6991291c17f4e3e",
    "mode": 420
  },
  "src/linux_time64_values_v1.hepta": {
    "bytes": 19589,
    "sha256": "5c774fd235bb253655835e7237235f3e8dc3f885b59708d52edfcb4fd84982f1",
    "git_blob": "e47232fcc904c97aa5c8feffaf68f7e855a2cfc0",
    "mode": 420
  },
  "tests/fixtures/linux_ktime_units_v1/generate_hia_selfhost.py.txt": {
    "bytes": 86483,
    "sha256": "3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0",
    "git_blob": "5a509c2592420c6fcb869be2dc41da2e1630a419",
    "mode": 420
  },
  "tests/fixtures/linux_ktime_units_v1/hia_selfhost_signed.py.txt": {
    "bytes": 3642,
    "sha256": "eb3140aed200e975f613b68b9e4d386dd3a8343596439dfa747646e93c40b555",
    "git_blob": "d831a704c6e21eb9d2bcf145d18a229c53916b5d",
    "mode": 420
  },
  "tests/linux_clocksource_cyc2ns_v1_cases.py": {
    "bytes": 2777,
    "sha256": "91b257542cd6a6571185f8399fb39f9c871837acee6b4a70146d98c7b5bad6b9",
    "git_blob": "ac782f53bba52ea87aa9e17e00136189eead2cd7",
    "mode": 420
  },
  "tests/linux_clocksource_cyc2ns_v1_reference.py": {
    "bytes": 1494,
    "sha256": "c44ada1071d18ce5e3ef03c1dd4abb05eced3a742fda0ab2cbf3f432cd8aa531",
    "git_blob": "2b2b75b8ad445206f80c24199ac2b85fd0a4c5c3",
    "mode": 420
  },
  "tests/linux_clocksource_cyc2ns_v1_text.py": {
    "bytes": 13476,
    "sha256": "11197b8afd8f6808f70814048968fc4f294ba4065e7e9ae6c8af6434395cc5c3",
    "git_blob": "eb5c47d4fda3972517bf62c676fcf30f2bc0f705",
    "mode": 420
  },
  "tests/linux_clocksource_delta_v1_text.py": {
    "bytes": 10576,
    "sha256": "f220c5fa5038b0608c516ea14549bebf284ffcc69775be6c7fdcb13835a8266e",
    "git_blob": "898281b8e0fa1b658c305a270a4d57895ebd4b12",
    "mode": 420
  },
  "tests/linux_reference/clocksource_cyc2ns_locked/include/linux/clocksource.h": {
    "bytes": 11900,
    "sha256": "1ee6bfd650f9a7daa0fd566336860a525338046eb9ffa46ebc5762dbf8ce4d97",
    "git_blob": "283d7297aa79bf48aafa4c21b3b178f491963c56",
    "mode": 420
  },
  "tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h": {
    "bytes": 321,
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43",
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "mode": 420
  },
  "tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h": {
    "bytes": 1466,
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b",
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0",
    "mode": 420
  },
  "tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h": {
    "bytes": 863,
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a",
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
    "mode": 420
  },
  "tests/linux_reference/ktime_units_locked/include/linux/types.h": {
    "bytes": 7039,
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6",
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420
  },
  "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h": {
    "bytes": 1107,
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6",
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
    "mode": 420
  },
  "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h": {
    "bytes": 879,
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc",
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420
  },
  "tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h": {
    "bytes": 2035,
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd",
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420
  },
  "tests/test_linux_clocksource_cyc2ns_v1.py": {
    "bytes": 27543,
    "sha256": "5903ad759cebc5779eee29d791b295cec3b366c4c2b49075933693b18583b021",
    "git_blob": "1a2b99a94760fa942e415792258f988a723835a7",
    "mode": 420
  },
  "tools/author_linux_clocksource_cyc2ns_v1.py": {
    "bytes": 19766,
    "sha256": "d7533a149f8b116c2a5ad5242c13557c2c4fedcc52c8a64e99e5f4c382f647c4",
    "git_blob": "b97fa4f9c8b64f8576873ed9db19149e17f481ba",
    "mode": 420
  }
}''')
CYC_EXTRA_PINS = json.loads(r'''{
  "compatibility/native-linux-clocksource-cyc2ns-v1-abi.json": {
    "bytes": 2973,
    "sha256": "bed9b165a1c7ca5e3105d56f7239d6a3ddb829426d9e7e2d09b589cdce4a4150",
    "git_blob": "bb6b38d8b9ecb3ebb8f195247ce8ba5a63d53500",
    "mode": 420
  },
  "compatibility/native-linux-clocksource-cyc2ns-v1-linux-source-lock.json": {
    "bytes": 5298,
    "sha256": "343a88812d559157e098a84ea0af85ebce3179e8f7f2ab6db3786bdce74cb14c",
    "git_blob": "9de6dd9520106f10184076fedc438be8d8f197f5",
    "mode": 420
  },
  "docs/native-linux-clocksource-cyc2ns-v1.md": {
    "bytes": 7006,
    "sha256": "2c706f54639f1af80ccc184c8e31cf58e9e621b1b1cd6f1fe68873a164796bd7",
    "git_blob": "553bdbd844eff25d49d9981e1c745eb745a3ea1e",
    "mode": 420
  },
  "src/linux_clocksource_cyc2ns_v1.hepta": {
    "bytes": 3211,
    "sha256": "9bf22d6e01e0fc6b70f6c8f1b9ef84989212a9b5bf7f1dcdcce7cd652bfdaec6",
    "git_blob": "e750186f18bfbd4c9b5db7e8a6991291c17f4e3e",
    "mode": 420
  },
  "tests/linux_clocksource_cyc2ns_v1_cases.py": {
    "bytes": 2777,
    "sha256": "91b257542cd6a6571185f8399fb39f9c871837acee6b4a70146d98c7b5bad6b9",
    "git_blob": "ac782f53bba52ea87aa9e17e00136189eead2cd7",
    "mode": 420
  },
  "tests/linux_clocksource_cyc2ns_v1_reference.py": {
    "bytes": 1494,
    "sha256": "c44ada1071d18ce5e3ef03c1dd4abb05eced3a742fda0ab2cbf3f432cd8aa531",
    "git_blob": "2b2b75b8ad445206f80c24199ac2b85fd0a4c5c3",
    "mode": 420
  },
  "tests/linux_clocksource_cyc2ns_v1_text.py": {
    "bytes": 13476,
    "sha256": "11197b8afd8f6808f70814048968fc4f294ba4065e7e9ae6c8af6434395cc5c3",
    "git_blob": "eb5c47d4fda3972517bf62c676fcf30f2bc0f705",
    "mode": 420
  },
  "tests/linux_reference/clocksource_cyc2ns_locked/include/linux/clocksource.h": {
    "bytes": 11900,
    "sha256": "1ee6bfd650f9a7daa0fd566336860a525338046eb9ffa46ebc5762dbf8ce4d97",
    "git_blob": "283d7297aa79bf48aafa4c21b3b178f491963c56",
    "mode": 420
  },
  "tests/test_linux_clocksource_cyc2ns_v1.py": {
    "bytes": 27543,
    "sha256": "5903ad759cebc5779eee29d791b295cec3b366c4c2b49075933693b18583b021",
    "git_blob": "1a2b99a94760fa942e415792258f988a723835a7",
    "mode": 420
  },
  "tools/author_linux_clocksource_cyc2ns_v1.py": {
    "bytes": 19766,
    "sha256": "d7533a149f8b116c2a5ad5242c13557c2c4fedcc52c8a64e99e5f4c382f647c4",
    "git_blob": "b97fa4f9c8b64f8576873ed9db19149e17f481ba",
    "mode": 420
  },
  "tests/linux_clocksource_cyc2ns_native_cases.py": {
    "bytes": 7966,
    "sha256": "e6b3b23590f725b18d07f4b337e9c183d0c291d44433677a1b8e38c6494d4957",
    "git_blob": "14c7d051b049a80b268e41596001dde31cfa6553",
    "mode": 420
  },
  "tests/test_linux_clocksource_cyc2ns_native_cases.py": {
    "bytes": 14744,
    "sha256": "fd8a7c0d167812882938d6d81d47128eb8652097b04543eb77ec22ca3e5600c3",
    "git_blob": "8338ebc37040305b2c6571bea4e02534ad484507",
    "mode": 420
  },
  "tests/fixtures/linux_clocksource_cyc2ns_native_integration/test_linux_time64_native_static.clockdelta.py.txt": {
    "bytes": 256541,
    "sha256": "67ed17cd14aa60c53819907cc01283dd8213c924e7fd24695e0cda58c0e106f2",
    "git_blob": "eefe92b06d78921e995a3e2477f5d68fdb7eb72f",
    "mode": 420
  },
  "tests/fixtures/linux_clocksource_cyc2ns_native_integration/run_linux_ktime_leaf_checks.clockdelta.py.txt": {
    "bytes": 48088,
    "sha256": "33a12100b4c9c983b85b076f7f28275d7f852488452282e253158a7fe92d3f16",
    "git_blob": "baf569e575161952e38e735730232a0d6ce7fa91",
    "mode": 420
  },
  "docs/native-linux-clocksource-cyc2ns-v1-integration.md": {
    "bytes": 7984,
    "sha256": "689cafa43aad9d5d15348664a372e96d6487718e3b8b48e157d2c8eba89fa459",
    "git_blob": "dcbb6c58e02dc922c3a9a46d8eaaeb1a0331ace7",
    "mode": 420
  }
}''')
CYC_CURRENT_FILES = json.loads(r'''{
  "tests/linux_time64_native.py": {
    "bytes": 52853,
    "git_blob": "264d5a949a17af1871b7e170bdc6bec43ea4ed3f",
    "mode": 420,
    "sha256": "ab32a4f41a1607384bc49bb60e73b7b92a9602eafa53c2c38f539c56c469e138"
  },
  "tools/run_linux_ktime_leaf_checks.py": {
    "bytes": 89775,
    "git_blob": "07dfc489e3992ea0a267e1e7053fad1571e5eeec",
    "mode": 420,
    "sha256": "b693e7e6a06da3630dcddab2cfa8c50c5438263078959108e6732770c6e0a498"
  },
  "tools/linux_time64_native.mk": {
    "bytes": 13734,
    "git_blob": "35f18772c2283ff8fdc3bbeadc685c20d66cd659",
    "mode": 420,
    "sha256": "bf808c4c68cca9e892622004eae98fe4f84c3942e5c0aaa2e9f5d85f6df1e93b"
  },
  ".github/workflows/native-linux-time64-values-v1.yml": {
    "bytes": 15175,
    "git_blob": "21d7f50e885fbe9ce042a6f3db03633f5e2561b3",
    "mode": 420,
    "sha256": "778961b01e7baf3b2e418da95cba60f66646167846b1b92d1fc3950475a253c9"
  }
}''')
CYC_SYNTHETIC_EVIDENCE = {}


def restore_cyc_text(source, edits, current_git, parent_git):
    """Accept only the exact candidate or exact parent, then invert all edits."""
    # Normalize only an exact complete mult_shift descendant for historical assertions.
    source = restore_mult_if_current(source)
    actual = static.git_blob(source.encode())
    if actual == parent_git:
        return source
    assert actual == current_git
    restored = source
    for edit in reversed(edits):
        count = edit.get("count", 1)
        assert restored.count(edit["new"]) == count
        restored = restored.replace(edit["new"], edit["old"])
    assert static.git_blob(restored.encode()) == parent_git
    return restored


def restore_cyc_native(source):
    return restore_cyc_text(source, CYC_NATIVE_EDITS, CYC_NATIVE_GIT, CYC_NATIVE_PARENT_GIT)


def cyc_inputs():
    return sorted(set(clock_inputs()) | {ROOT / name for name in CYC_SOURCE_PINS}
                  | {ROOT / name for name in CYC_EXTRA_PINS}
                  | {ROOT / CYC_LAUNCHER, ROOT / CYC_CONTROL_PARENT, ROOT / CYC_DOC})


def cyc_snapshot():
    result = {}
    for path in cyc_inputs():
        assert path.is_file() and not path.is_symlink()
        raw = path.read_bytes()
        result[path.relative_to(ROOT).as_posix()] = {
            "bytes": len(raw), "sha256": static.sha(raw),
            "git_blob": static.git_blob(raw), "mode": stat.S_IMODE(path.stat().st_mode)}
    return result


def cyc_prior_methods(source):
    wanted = {"StaticAdmissionControls", "ThreeLeafIntegrationControls",
              "ClocksourceIntegrationControls"}
    result = {}
    lines = source.splitlines(keepends=True)
    for node in ast.parse(source).body:
        if isinstance(node, ast.ClassDef) and node.name in wanted:
            for child in node.body:
                if isinstance(child, ast.FunctionDef) and child.name.startswith("test_"):
                    result[(node.name, child.name)] = "".join(lines[child.lineno - 1:child.end_lineno])
    assert len(result) == 66
    return result


def cyc_data_branch(source, root, subject):
    """Run only the exact new source-set insertion, never the generic module."""
    whole = ast.parse(complete_block(source, "source_paths")).body[0]
    expected = ast.parse('if subject["name"] == "clocksource_cyc2ns":\n'
                         '    paths.update(subject["cases"].author_data_paths(ROOT, component=subject["name"]))\n').body[0]
    matches = [node for node in whole.body
               if isinstance(node, ast.If) and ast.dump(node) == ast.dump(expected)]
    assert len(matches) == 1
    namespace = {"ROOT": root, "subject": subject, "paths": set()}
    exec(compile(ast.Module(body=matches, type_ignores=[]),
                 "exact-cyc2ns-data-insertion.pure-control", "exec"), namespace)
    return namespace["paths"]


def cyc_observation(case, alignment, functions, subject):
    result, expected = subject["cases"].expected(case)
    initial = bytes(case["args"][3])
    payload = bytes(expected[3])
    prefix = functions["guard"](3, 0, 32 + alignment)
    suffix = functions["guard"](3, 1, 32)
    # Fixed synthetic addresses are data. No pointer is dereferenced.
    allocation = 0x400000
    return {"id": case["id"], "entry": case["entry"], "alignment": alignment,
            "result": result, "arguments": functions["encoded_arguments"](case["args"]),
            "roots": [{"index": 3, "allocation_address": allocation,
                       "address": allocation + len(prefix),
                       "before_hex": (prefix + initial + suffix).hex(),
                       "after_hex": (prefix + payload + suffix).hex()}]}


def cyc_model_journal(subject, functions, rows):
    path = OUTPUT / "cyc2ns-synthetic-observations.jsonl"
    counts = {0: 0, (1 << 64) - 22: 0}
    records = 0
    spans = 0
    with path.open("x", encoding="utf-8") as stream:
        for alignment in functions["campaign_alignments"](subject):
            for case in rows:
                observation = cyc_observation(case, alignment, functions, subject)
                spans += functions["validate_observation"](case, alignment, observation, subject)
                counts[observation["result"]] += 1
                records += 1
                stream.write(json.dumps(observation, sort_keys=True) + "\n")
    assert records == 39712 and counts == {0: 38000, (1 << 64) - 22: 1712}
    assert spans == 3004784
    raw = path.read_bytes()
    result = {"path": str(path), "bytes": len(raw), "sha256": static.sha(raw),
              "git_blob": static.git_blob(raw), "mode": stat.S_IMODE(path.stat().st_mode),
              "rows": records, "complete_synthetic_root_span_bytes": spans,
              "successes": counts[0], "refusals": counts[(1 << 64) - 22],
              "scope": "Independent integer oracle and synthetic roots only; no native calls"}
    CYC_SYNTHETIC_EVIDENCE.update(result)
    return result


class Cyc2nsIntegrationControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.current = restore_mult_if_current((ROOT / "tests/linux_time64_native.py").read_text())
        assert static.git_blob(cls.current.encode()) == CYC_NATIVE_GIT
        cls.ancestor = restore_cyc_native(cls.current)
        cls.helper = (ROOT / "tests/linux_time64_native_static.py").read_bytes()
        assert static.git_blob(cls.helper) == THREE_STATIC_GIT
        cls.functions = pure_clock_functions(cls.current, ROOT)
        cls.subject = cls.functions["component"](CYC_COMPONENT)
        cls.rows = cls.functions["validate_cases"](cls.subject)

    def test_cyc_complete_inverse_and_all_66_prior_methods(self):
        parent = (ROOT / CYC_CONTROL_PARENT).read_bytes()
        self.assertEqual(static.git_blob(parent), CYC_CONTROL_PARENT_GIT)
        self.assertEqual(cyc_prior_methods(parent.decode()), cyc_prior_methods(Path(__file__).read_text()))
        self.assertEqual(static.git_blob(self.ancestor.encode()), CYC_NATIVE_PARENT_GIT)
        restored = self.current
        for edit in reversed(CYC_NATIVE_EDITS):
            self.assertEqual(restored.count(edit["new"]), 1)
            restored = restored.replace(edit["new"], edit["old"], 1)
        self.assertEqual(restored, self.ancestor)
        for edit in CYC_NATIVE_EDITS:
            with self.assertRaises(AssertionError):
                restore_cyc_native(self.current.replace(edit["new"], edit["new"] + " ", 1))
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])

    def test_actual_cyc_registry_and_other_component_alignment_policies(self):
        old = literal_assignment(self.ancestor, "COMPONENTS")
        corpora = literal_assignment(self.ancestor, "CORPUS_MODULES")
        self.assertEqual(len(old), 13)
        self.assertEqual(literal_assignment(self.current, "COMPONENTS"),
                         old | {CYC_COMPONENT: "linux_clocksource_cyc2ns_v1"})
        self.assertEqual(literal_assignment(self.current, "CORPUS_MODULES"),
                         corpora | {CYC_COMPONENT: ("linux_clocksource_cyc2ns_native_cases",
                                                   "linux_clocksource_cyc2ns_v1_reference")})
        self.assertEqual(self.subject["cases"].__name__, "linux_clocksource_cyc2ns_native_cases")
        self.assertEqual(self.subject["reference"].__name__, "linux_clocksource_cyc2ns_v1_reference")
        self.assertEqual(tuple(self.subject["reference"].EXPORTS), (CYC_EXPORT,))
        old_functions = pure_clock_functions(self.ancestor, ROOT)
        for name in old:
            for codes in ([1], [1, 1, 1, 1, 1, 1], [6, 7], [1, 7]):
                sample = {"name": name, "exports": [{"parameter_codes": codes}]}
                self.assertEqual(self.functions["campaign_alignments"](sample),
                                 old_functions["campaign_alignments"](sample))
        unnamed = {"exports": [{"parameter_codes": [6, 7]}]}
        self.assertEqual(self.functions["campaign_alignments"](unnamed), (0, 1))
        self.assertEqual(self.functions["campaign_alignments"](self.subject), tuple(range(8)))
        self.assertEqual(literal_assignment(self.current, "ALIGNMENTS"), (0, 1))

    def test_actual_cyc_five_word_ordinary_record_and_refusals(self):
        contract = self.subject["contract"]
        records = [[CYC_EXPORT, 2, [1, 1, 1, 7], 1, 12, 5, 0, 1]]
        self.assertEqual(self.functions["expected_records"](self.subject), records)
        self.assertEqual(static.expected_records(contract), records)
        self.assertEqual(static.composition(contract), {
            "roles": ["time64"], "exports": [CYC_EXPORT], "objects": 1,
            "records": 1, "relocations": 0, "export_count": 1, "metadata_bytes": 352})
        variants = []
        for key, value in (("profile", "other"), ("imports", ["foreign"]),
                           ("import_count", 1), ("export_count", 2)):
            bad = copy.deepcopy(contract); bad[key] = value; variants.append(bad)
        for key, value in (("scalar_register_words", 6), ("metadata_contract", 0),
                           ("parameter_codes", [6, 6, 6, 7]), ("effect_mask", -1)):
            bad = copy.deepcopy(contract); bad["exports"][0][key] = value; variants.append(bad)
        bad = copy.deepcopy(contract)
        bad["exports"][0].update(result="bool", result_code=5, canonical_result_values=[0, 1])
        variants.append(bad)
        for index, bad in enumerate(variants):
            with self.subTest(mutation=index), self.assertRaises(AssertionError):
                static.composition(bad)
        self.assertEqual(static.git_blob(self.helper), "8ee2dcae191015a71a8301a4559e853da09a16a6")

    def test_actual_cyc_explicit_data_insertion_precedes_ast_walk(self):
        import linux_clocksource_cyc2ns_native_cases as adapter
        current = complete_block(self.current, "source_paths")
        insertion = ('    if subject["name"] == "clocksource_cyc2ns":\n'
                     '        paths.update(subject["cases"].author_data_paths(ROOT, component=subject["name"]))\n')
        self.assertEqual(current.count(insertion), 1)
        self.assertLess(current.index(insertion), current.index("    pending = list(paths)"))
        self.assertEqual(current.replace(insertion, "", 1),
                         complete_block(self.ancestor, "source_paths"))
        self.assertEqual(cyc_data_branch(self.current, ROOT, self.subject),
                         {ROOT / pin["path"] for pin in adapter.AUTHOR_DATA_PINS})
        self.assertEqual(len(adapter.AUTHOR_DATA_PINS), 13)
        class ForbiddenCases:
            def author_data_paths(self, *args, **kwargs):
                raise AssertionError("other component must not touch cyc2ns reader")
        for name in literal_assignment(self.ancestor, "COMPONENTS"):
            self.assertEqual(cyc_data_branch(self.current, object(),
                                             {"name": name, "cases": ForbiddenCases()}), set())
        lock = json.loads((ROOT / "compatibility/native-linux-clocksource-cyc2ns-v1-linux-source-lock.json").read_bytes())
        expected = {ROOT / "compatibility/native-linux-clocksource-cyc2ns-v1-linux-source-lock.json"}
        expected.update(ROOT / pin["local_path"] for pin in lock["files"])
        self.assertEqual(len(lock["files"]), 8)
        self.assertEqual(self.functions["locked_linux_paths"](self.subject), expected)

    def test_actual_cyc_full_corpus_synthetic_roots_at_all_eight_alignments(self):
        import linux_clocksource_cyc2ns_v1_cases as original
        self.assertEqual(self.rows, list(original.selected_cases()))
        self.assertEqual(len(self.rows), 4964)
        self.assertEqual(len({row["id"] for row in self.rows}), 4964)
        result = cyc_model_journal(self.subject, self.functions, self.rows)
        self.assertEqual(result["rows"], 39712)
        self.assertEqual(result["complete_synthetic_root_span_bytes"], 3004784)
        self.assertEqual((result["successes"], result["refusals"]), (38000, 1712))
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])

    def test_actual_cyc_observer_preserves_wide_arguments_and_signed_data(self):
        mask = (1 << 64) - 1
        case = {"id": "wide-bits", "entry": CYC_EXPORT, "output_index": 3,
                "args": (mask, (1 << 63) + 1, 1 << 32, bytearray(b"\xa5" * 8))}
        status, output = self.subject["cases"].expected(case)
        self.assertEqual(status, 0)
        self.assertEqual(bytes(output[3]), b"\xff" * 8)
        for alignment in range(8):
            observation = cyc_observation(case, alignment, self.functions, self.subject)
            self.assertEqual(self.functions["validate_observation"](case, alignment, observation, self.subject),
                             72 + alignment)
            for wrong in (mask, mask - 21, -1, False, 0.0):
                with self.assertRaises(AssertionError):
                    self.functions["validate_observation"](
                        case, alignment, dict(observation, result=wrong), self.subject)
            for index in range(3):
                wrong_args = list(case["args"])
                wrong_args[index] &= (1 << 32) - 1
                changed = dict(observation, arguments=self.functions["encoded_arguments"](wrong_args))
                with self.assertRaises(AssertionError):
                    self.functions["validate_observation"](case, alignment, changed, self.subject)
        invalid = {"id": "bad-normalized-shift", "entry": CYC_EXPORT, "output_index": 3,
                   "args": (mask, mask, mask, bytearray(b"\x5a" * 8))}
        status, after = self.subject["cases"].expected(invalid)
        self.assertEqual(status, mask - 21)
        self.assertEqual(after, invalid["args"])

    def test_actual_cyc_observer_refuses_partial_payload_guard_and_geometry_changes(self):
        mask = (1 << 64) - 1
        for length, shift in ((0, 0), (7, 0), (8, 64), (8, 0), (9, 0), (64, 0)):
            case = {"id": "geometry", "entry": CYC_EXPORT, "output_index": 3,
                    "args": (mask, 3, shift, bytearray(b"\x96" * length))}
            for alignment in range(8):
                good = cyc_observation(case, alignment, self.functions, self.subject)
                self.functions["validate_observation"](case, alignment, good, self.subject)
                root = good["roots"][0]
                before, after = bytes.fromhex(root["before_hex"]), bytes.fromhex(root["after_hex"])
                variants = []
                for position in {0, 31 + alignment, len(after) - 1,
                                 min(32 + alignment, len(after) - 1)}:
                    bad = bytearray(after); bad[position] ^= 1
                    variants.append(dict(root, after_hex=bad.hex()))
                bad = bytearray(before); bad[-1] ^= 1
                variants.extend((dict(root, before_hex=bad.hex()), dict(root, index=0),
                                 dict(root, address=root["address"] + 1),
                                 dict(root, allocation_address=-1),
                                 dict(root, address=(1 << 64) + root["address"])))
                for changed in variants:
                    with self.assertRaises(AssertionError):
                        self.functions["validate_observation"](
                            case, alignment, dict(good, roots=[changed]), self.subject)
                for changed in (dict(good, roots=[]), dict(good, roots=[root, root]),
                                dict(good, alignment=(alignment + 1) % 8)):
                    with self.assertRaises(AssertionError):
                        self.functions["validate_observation"](case, alignment, changed, self.subject)
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])

    def test_actual_cyc_machine_functions_and_five_word_marshal_are_unchanged(self):
        old_nodes = [node for node in ast.parse(self.ancestor).body
                     if isinstance(node, (ast.FunctionDef, ast.ClassDef))]
        for node in old_nodes:
            if node.name not in {"source_paths", "campaign_alignments"}:
                self.assertEqual(complete_block(self.current, node.name),
                                 complete_block(self.ancestor, node.name), node.name)
        self.assertEqual(len(old_nodes), len([node for node in ast.parse(self.current).body
                                             if isinstance(node, (ast.FunctionDef, ast.ClassDef))]))
        for name in ("run_host", "verify_host", "loaded_exports", "GuardedRoot",
                     "validate_observation", "inspect_object", "text_binding",
                     "measure_stack", "build", "verify_build"):
            self.assertEqual(complete_block(self.current, name), complete_block(self.ancestor, name))
        export, = self.subject["exports"]
        self.assertEqual(sum(2 if code in (6, 7) else 1 for code in export["parameter_codes"]), 5)
        self.assertEqual([index for index, code in enumerate(export["parameter_codes"])
                          if code in (6, 7)], [3])
        self.assertIn("function.restype = ctypes.c_uint64", complete_block(self.current, "loaded_exports"))
        self.assertNotIn("ctypes.c_bool", self.current)
        self.assertEqual(check_gnu_link_command_contract(self.helper.decode())["recorded_argument_count"], 10)

    def test_actual_cyc_six_branch_launcher_has_complete_inverse(self):
        current = restore_mult_if_current((ROOT / CYC_LAUNCHER).read_text())
        parent = restore_cyc_text(current, CYC_LAUNCHER_EDITS, CYC_LAUNCHER_GIT,
                                  CYC_LAUNCHER_PARENT_GIT)
        self.assertEqual(parent, (ROOT / CLOCK_LAUNCHER).read_text())
        old_components = literal_assignment(parent, "COMPONENTS")
        new_components = literal_assignment(current, "COMPONENTS")
        self.assertEqual({name: new_components[name] for name in old_components}, old_components)
        self.assertEqual(set(new_components) - set(old_components), {CYC_COMPONENT})
        config = new_components[CYC_COMPONENT]
        self.assertEqual(config["tests"], [["tests/test_linux_clocksource_cyc2ns_v1.py",
                                            "ClocksourceCyc2nsTests", 14]])
        self.assertEqual((config["expected_tests"], config["expected_vectors"]), (14, 4964))
        self.assertEqual(config["source_commit"], "f955b63efb95b891090e258785383ce2fcad6728")
        self.assertEqual(set(config["input_paths"]), set(CYC_SOURCE_PINS))
        old_pins = literal_assignment(parent, "SOURCE_PIN_TABLE")
        new_pins = literal_assignment(current, "SOURCE_PIN_TABLE")
        self.assertEqual({name: new_pins[name] for name in old_pins}, old_pins)
        self.assertEqual(len(new_pins), 90)
        self.assertEqual(sum(row["expected_tests"] for row in new_components.values()), 96)
        self.assertEqual(sum(row["expected_vectors"] for row in new_components.values()), 58184)
        for name in ("under", "identity", "emit_json", "require_root_output", "read_inputs",
                     "inventory", "copy_stage", "exact_tests"):
            self.assertEqual(complete_block(current, name), complete_block(parent, name))
        for name in ("run_controls", "main"):
            actual, ancestor = complete_block(current, name), complete_block(parent, name)
            replacements = [edit for edit in CYC_LAUNCHER_EDITS if edit["new"] in actual]
            self.assertEqual(len(replacements), 1)
            self.assertEqual(actual.replace(replacements[0]["new"], replacements[0]["old"], 1), ancestor)

    def test_actual_cyc_launcher_stages_exact_22_inputs_and_rejects_changes(self):
        current = (ROOT / CYC_LAUNCHER).read_text()
        config = literal_assignment(current, "COMPONENTS")[CYC_COMPONENT]
        pins = {name: literal_assignment(current, "SOURCE_PIN_TABLE")[name]
                for name in config["input_paths"]}
        self.assertEqual(pins, CYC_SOURCE_PINS)
        functions = pure_leaf_entry_filesystem(current)
        with tempfile.TemporaryDirectory(prefix="cyc2ns-entry-", dir=OUTPUT) as folder:
            base = Path(folder).resolve()
            before, buffers = functions["read_inputs"](ROOT, pins)
            stage = base / "HeptaKernel"
            staged = functions["copy_stage"](ROOT, stage, before, buffers, pins)
            self.assertEqual(functions["inventory"](stage, pins), set(pins))
            self.assertEqual({name: {key: row[key] for key in ("bytes", "sha256", "git_blob", "mode")}
                              for name, row in staged.items()}, pins)
            for path, class_name, count in config["tests"]:
                self.assertEqual(len(functions["exact_tests"](buffers[path], class_name, count)), 14)
            victim = stage / "src/linux_clocksource_cyc2ns_v1.hepta"
            raw = victim.read_bytes(); victim.write_bytes(raw + b"\n")
            with self.assertRaises(ValueError):
                functions["read_inputs"](stage, pins)
            victim.write_bytes(raw); victim.chmod(0o600)
            with self.assertRaises(ValueError):
                functions["read_inputs"](stage, pins)
            victim.chmod(0o644)
            extra = stage / "not-declared"
            extra.write_bytes(b"x")
            with self.assertRaises(ValueError):
                functions["inventory"](stage, pins)
            extra.unlink()
            self.assertEqual(set(functions["read_inputs"](stage, pins)[0]), set(pins))
        # This control validates entry configuration/staging only, not 14 repeated HIA tests.
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])

    def test_actual_cyc_make_workflow_have_complete_inverse_and_trigger_coverage(self):
        make = restore_mult_if_current((ROOT / "tools/linux_time64_native.mk").read_text())
        workflow = restore_mult_if_current((ROOT / ".github/workflows/native-linux-time64-values-v1.yml").read_text())
        old_make = restore_cyc_text(make, CYC_MAKE_EDITS, CYC_MAKE_GIT, CYC_MAKE_PARENT_GIT)
        old_workflow = restore_cyc_text(workflow, CYC_WORKFLOW_EDITS, CYC_WORKFLOW_GIT,
                                        CYC_WORKFLOW_PARENT_GIT)
        recipe = ('test-linux-time64-clocksource_cyc2ns-source:\n'
                  '\t$(call time64_alias_logged,clocksource-cyc2ns-source,tools/run_linux_ktime_leaf_checks.py'
                  ' --component clocksource_cyc2ns --output "$(TIME64_NATIVE_WORK)/clocksource-cyc2ns-source")\n')
        self.assertEqual(make.count(recipe), 1)
        self.assertEqual(make[make.index("build-linux-time64-native:\n"):],
                         old_make[old_make.index("build-linux-time64-native:\n"):])
        self.assertEqual(complete_block((ROOT / CYC_LAUNCHER).read_text(), "main").count(
            "sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode"), 1)
        new_filters = {"tests/linux_reference/clocksource_cyc2ns_locked/**",
                       "tests/fixtures/linux_clocksource_cyc2ns_native_integration/**"}
        for event in ("push", "pull_request"):
            current = clock_workflow_patterns(workflow, event)
            previous = clock_workflow_patterns(old_workflow, event)
            self.assertEqual([path for path in current if path not in new_filters], previous)
            self.assertTrue(new_filters <= set(current))
            for relative in {path.relative_to(ROOT).as_posix() for path in cyc_inputs()}:
                self.assertTrue(any(github_path_pattern(relative, pattern) for pattern in current),
                                (event, relative))
        self.assertEqual(workflow.count(", clocksource_cyc2ns]"), 1)
        self.assertEqual(workflow[workflow.index("\npermissions:\n"):].replace(
            ", clocksource_cyc2ns]", "]", 1), old_workflow[old_workflow.index("\npermissions:\n"):])
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])

    def test_actual_cyc_input_identities_and_independent_adapter_route(self):
        for relative, pin in {**CYC_SOURCE_PINS, **CYC_EXTRA_PINS, **CYC_CURRENT_FILES}.items():
            path = ROOT / relative
            self.assertTrue(path.resolve() == path and path.is_file() and not path.is_symlink())
            raw = path.read_bytes()
            self.assertEqual({"bytes": len(raw), "sha256": static.sha(raw),
                              "git_blob": static.git_blob(raw),
                              "mode": stat.S_IMODE(path.stat().st_mode)}, pin, relative)
        self.assertEqual(len(cyc_inputs()), 144)
        self.assertEqual(len(cyc_prior_methods(Path(__file__).read_text())), 66)
        adapter_source = (ROOT / "tests/linux_clocksource_cyc2ns_native_cases.py").read_text()
        self.assertIn('return source_reference.expected(case)', complete_block(adapter_source, "expected"))
        self.assertIn('source_cases.selected_cases()', complete_block(adapter_source, "selected_cases"))
        self.assertNotIn("linux_time64_native", adapter_source)
        model = self.subject["reference"]
        for row in self.rows:
            initial = self.functions["encoded_arguments"](row["args"])
            self.assertEqual(self.subject["cases"].expected(row), model.expected(row))
            self.assertEqual(self.functions["encoded_arguments"](row["args"]), initial)
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])



# Current mult_shift integration: explicit complete ancestors; no module/global replacement.
MULT_COMPONENT = "clock_mult_shift"
MULT_EXPORT = "native_linux_clock_mult_shift_v1"
MULT_CONTROL_PARENT = "tests/fixtures/linux_clock_mult_shift_native_integration/test_linux_time64_native_static.cyc2ns.py.txt"
MULT_CONTROL_PARENT_GIT = "1eeab0a12070211278d3117c2d5b0d84bd397bc1"
MULT_LAUNCHER_PARENT = "tests/fixtures/linux_clock_mult_shift_native_integration/run_linux_ktime_leaf_checks.cyc2ns.py.txt"
MULT_LAUNCHER_PARENT_GIT = "fdfde2d6fc8e92747f6c42cce2e28fd5ca59e8b0"
MULT_DOC = "docs/native-linux-clock-mult-shift-v1-integration.md"
MULT_NATIVE_GIT = "e47ccca4900b379c3aa1db9daff8083c9db7fddd"
MULT_LAUNCHER_GIT = "f50f34015bc672275b8f569d9d9dbf5ae2743110"
MULT_MAKE_GIT = "41eaf70a2834f3e83501245d5546092cf6a910f6"
MULT_WORKFLOW_GIT = "4ab29ab5d14545b63c9a17b1aa10bbf8abcba3ef"
MULT_NATIVE_EDITS = json.loads(r'''[
  {
    "old": "    \"clocksource_cyc2ns\": \"linux_clocksource_cyc2ns_v1\",\n}",
    "new": "    \"clocksource_cyc2ns\": \"linux_clocksource_cyc2ns_v1\",\n    \"clock_mult_shift\": \"linux_clock_mult_shift_v1\",\n}",
    "count": 1
  },
  {
    "old": "    \"clocksource_cyc2ns\": (\"linux_clocksource_cyc2ns_native_cases\", \"linux_clocksource_cyc2ns_v1_reference\"),\n}",
    "new": "    \"clocksource_cyc2ns\": (\"linux_clocksource_cyc2ns_native_cases\", \"linux_clocksource_cyc2ns_v1_reference\"),\n    \"clock_mult_shift\": (\"linux_clock_mult_shift_native_cases\", \"linux_clock_mult_shift_v1_reference\"),\n}",
    "count": 1
  },
  {
    "old": "    if subject[\"name\"] == \"clocksource_cyc2ns\":\n        paths.update(subject[\"cases\"].author_data_paths(ROOT, component=subject[\"name\"]))\n",
    "new": "    if subject[\"name\"] == \"clocksource_cyc2ns\":\n        paths.update(subject[\"cases\"].author_data_paths(ROOT, component=subject[\"name\"]))\n    if subject[\"name\"] == \"clock_mult_shift\":\n        paths.update(subject[\"cases\"].author_data_paths(ROOT, component=subject[\"name\"]))\n",
    "count": 1
  },
  {
    "old": "def campaign_alignments(subject):\n    if subject.get(\"name\") == \"clocksource_cyc2ns\":",
    "new": "def campaign_alignments(subject):\n    if subject.get(\"name\") == \"clock_mult_shift\":\n        return (0, 1, 2, 3, 4, 5, 6, 7)\n    if subject.get(\"name\") == \"clocksource_cyc2ns\":",
    "count": 1
  }
]''')
MULT_LAUNCHER_EDITS = json.loads(r'''[
  {
    "old": "{\n  \"ktime_order\": {\n    \"tests\": [\n      [\n        \"tests/test_linux_ktime_order_v1_models.py\",\n        \"KtimeOrderTests\",\n        19\n      ]\n    ],\n    \"expected_vectors\": 8475,\n    \"text_module\": \"linux_ktime_order_v1_text\",\n    \"evidence_env\": \"\",\n    \"evidence_kind\": \"EVIDENCE\",\n    \"input_paths\": [\n      \"compatibility/hia-link-disjoint-toolchain-lock.json\",\n      \"compatibility/native-linux-jiffies64-v1-abi.json\",\n      \"compatibility/native-linux-ktime-order-v1-abi.json\",\n      \"compatibility/native-linux-ktime-order-v1-linux-source-lock.json\",\n      \"docs/native-linux-ktime-order-v1.md\",\n      \"src/linux_ktime_order_v1.hepta\",\n      \"src/linux_time64_values_v1.hepta\",\n      \"tests/linux_ktime_order_v1_cases.py\",\n      \"tests/linux_ktime_order_v1_reference.py\",\n      \"tests/linux_ktime_order_v1_text.py\",\n      \"tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_units_locked/include/linux/ktime.h\",\n      \"tests/linux_reference/ktime_units_locked/include/linux/types.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h\",\n      \"tests/test_linux_ktime_order_v1_models.py\",\n      \"tools/author_linux_ktime_order_v1.py\"\n    ],\n    \"expected_tests\": 19\n  },\n  \"ktime_set\": {\n    \"tests\": [\n      [\n        \"tests/test_linux_ktime_set_v1.py\",\n        \"KtimeSetTests\",\n        14\n      ]\n    ],\n    \"expected_vectors\": 9498,\n    \"text_module\": \"linux_ktime_set_v1_text\",\n    \"evidence_env\": \"\",\n    \"evidence_kind\": \"EVIDENCE\",\n    \"input_paths\": [\n      \"compatibility/hia-link-disjoint-toolchain-lock.json\",\n      \"compatibility/native-linux-ktime-set-v1-abi.json\",\n      \"compatibility/native-linux-ktime-set-v1-linux-source-lock.json\",\n      \"docs/native-linux-ktime-set-v1.md\",\n      \"src/linux_ktime_order_v1.hepta\",\n      \"src/linux_ktime_set_v1.hepta\",\n      \"tests/fixtures/linux_ktime_units_v1/generate_hia_selfhost.py.txt\",\n      \"tests/fixtures/linux_ktime_units_v1/hia_selfhost_signed.py.txt\",\n      \"tests/linux_ktime_set_v1_cases.py\",\n      \"tests/linux_ktime_set_v1_reference.py\",\n      \"tests/linux_ktime_set_v1_text.py\",\n      \"tests/linux_reference/ktime_delta_locked/Documentation/atomic_t.txt\",\n      \"tests/linux_reference/ktime_delta_locked/Makefile\",\n      \"tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_units_locked/include/linux/ktime.h\",\n      \"tests/linux_reference/ktime_units_locked/include/linux/types.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h\",\n      \"tests/linux_reference/ktime_units_locked/include/vdso/time64.h\",\n      \"tests/linux_reference/time64_locked/include/linux/time64.h\",\n      \"tests/test_linux_ktime_set_v1.py\",\n      \"tools/author_linux_ktime_set_v1.py\"\n    ],\n    \"expected_tests\": 14\n  },\n  \"ktime_add_safe\": {\n    \"tests\": [\n      [\n        \"tests/test_linux_ktime_add_safe_v1.py\",\n        \"KtimeAddSafeTests\",\n        14\n      ]\n    ],\n    \"expected_vectors\": 12033,\n    \"text_module\": \"linux_ktime_add_safe_v1_text\",\n    \"evidence_env\": \"HEPTA_KTIME_ADD_SAFE_EVIDENCE\",\n    \"evidence_kind\": \"EVIDENCE\",\n    \"input_paths\": [\n      \"compatibility/hia-link-disjoint-toolchain-lock.json\",\n      \"compatibility/native-linux-ktime-add-safe-v1-abi.json\",\n      \"compatibility/native-linux-ktime-add-safe-v1-linux-source-lock.json\",\n      \"docs/native-linux-ktime-add-safe-v1.md\",\n      \"src/linux_ktime_add_safe_v1.hepta\",\n      \"src/linux_ktime_order_v1.hepta\",\n      \"tests/fixtures/linux_ktime_units_v1/generate_hia_selfhost.py.txt\",\n      \"tests/fixtures/linux_ktime_units_v1/hia_selfhost_signed.py.txt\",\n      \"tests/linux_ktime_add_safe_v1_cases.py\",\n      \"tests/linux_ktime_add_safe_v1_reference.py\",\n      \"tests/linux_ktime_add_safe_v1_text.py\",\n      \"tests/linux_reference/ktime_add_safe_locked/kernel/time/hrtimer.c\",\n      \"tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_units_locked/include/linux/ktime.h\",\n      \"tests/linux_reference/ktime_units_locked/include/linux/types.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h\",\n      \"tests/linux_reference/ktime_units_locked/include/vdso/time64.h\",\n      \"tests/linux_reference/time64_locked/include/linux/time64.h\",\n      \"tests/test_linux_ktime_add_safe_v1.py\",\n      \"tools/author_linux_ktime_add_safe_v1.py\"\n    ],\n    \"expected_tests\": 14\n  },\n  \"ktime_delta\": {\n    \"tests\": [\n      [\n        \"tests/test_author_linux_ktime_delta_v1.py\",\n        \"DeltaSource\",\n        12\n      ],\n      [\n        \"tests/test_linux_ktime_delta_v1_models.py\",\n        \"DeltaModels\",\n        14\n      ]\n    ],\n    \"expected_vectors\": 3314,\n    \"text_module\": \"\",\n    \"evidence_env\": \"\",\n    \"evidence_kind\": \"delta_globals\",\n    \"input_paths\": [\n      \"compatibility/hia-link-disjoint-toolchain-lock.json\",\n      \"compatibility/native-linux-ktime-delta-v1-abi.json\",\n      \"compatibility/native-linux-ktime-delta-v1-linux-source-lock.json\",\n      \"compatibility/native-linux-ktime-units-v1-abi.json\",\n      \"docs/native-linux-ktime-delta-v1.md\",\n      \"src/linux_ktime_delta_v1.hepta\",\n      \"src/linux_ktime_units_v1.hepta\",\n      \"tests/fixtures/linux_ktime_delta_v1/generate_hia_selfhost.py.txt\",\n      \"tests/fixtures/linux_ktime_delta_v1/hia_selfhost_signed.py.txt\",\n      \"tests/fixtures/linux_ktime_delta_v1/units_interpreter.py.txt\",\n      \"tests/linux_ktime_delta_v1_cases.py\",\n      \"tests/linux_ktime_delta_v1_interpreter.py\",\n      \"tests/linux_ktime_delta_v1_reference.py\",\n      \"tests/linux_reference/ktime_delta_locked/Documentation/atomic_t.txt\",\n      \"tests/linux_reference/ktime_delta_locked/Documentation/core-api/wrappers/atomic_t.rst\",\n      \"tests/linux_reference/ktime_delta_locked/Makefile\",\n      \"tests/linux_reference/ktime_delta_locked/arch/x86/include/uapi/asm/bitsperlong.h\",\n      \"tests/linux_reference/ktime_delta_locked/include/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/ktime_delta_locked/include/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_delta_locked/include/linux/ktime.h\",\n      \"tests/linux_reference/ktime_delta_locked/include/linux/types.h\",\n      \"tests/linux_reference/ktime_delta_locked/include/uapi/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/ktime_delta_locked/include/uapi/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_delta_locked/include/uapi/linux/types.h\",\n      \"tests/linux_reference/ktime_delta_locked/include/vdso/time64.h\",\n      \"tests/test_author_linux_ktime_delta_v1.py\",\n      \"tests/test_linux_ktime_delta_v1_models.py\",\n      \"tools/author_linux_ktime_delta_v1.py\"\n    ],\n    \"expected_tests\": 26\n  },\n  \"clocksource_delta\": {\n    \"tests\": [\n      [\n        \"tests/test_linux_clocksource_delta_v1.py\",\n        \"ClocksourceDeltaTests\",\n        9\n      ]\n    ],\n    \"expected_vectors\": 19900,\n    \"text_module\": \"linux_clocksource_delta_v1_text\",\n    \"evidence_env\": \"\",\n    \"evidence_kind\": \"EVIDENCE\",\n    \"input_paths\": [\n      \"compatibility/hia-link-disjoint-toolchain-lock.json\",\n      \"compatibility/native-linux-clocksource-delta-v1-abi.json\",\n      \"compatibility/native-linux-clocksource-delta-v1-linux-source-lock.json\",\n      \"docs/native-linux-clocksource-delta-v1.md\",\n      \"src/linux_clocksource_delta_v1.hepta\",\n      \"src/linux_ktime_order_v1.hepta\",\n      \"tests/fixtures/linux_ktime_units_v1/generate_hia_selfhost.py.txt\",\n      \"tests/fixtures/linux_ktime_units_v1/hia_selfhost_signed.py.txt\",\n      \"tests/linux_clocksource_delta_v1_cases.py\",\n      \"tests/linux_clocksource_delta_v1_reference.py\",\n      \"tests/linux_clocksource_delta_v1_text.py\",\n      \"tests/linux_reference/clocksource_delta_locked/kernel/time/timekeeping_internal.h\",\n      \"tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_units_locked/include/linux/types.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h\",\n      \"tests/test_linux_clocksource_delta_v1.py\",\n      \"tools/author_linux_clocksource_delta_v1.py\"\n    ],\n    \"expected_tests\": 9\n  },\n  \"clocksource_cyc2ns\": {\n    \"tests\": [\n      [\n        \"tests/test_linux_clocksource_cyc2ns_v1.py\",\n        \"ClocksourceCyc2nsTests\",\n        14\n      ]\n    ],\n    \"expected_vectors\": 4964,\n    \"text_module\": \"linux_clocksource_cyc2ns_v1_text\",\n    \"evidence_env\": \"\",\n    \"evidence_kind\": \"EVIDENCE\",\n    \"input_paths\": [\n      \"compatibility/hia-link-disjoint-toolchain-lock.json\",\n      \"compatibility/native-linux-clocksource-cyc2ns-v1-abi.json\",\n      \"compatibility/native-linux-clocksource-cyc2ns-v1-linux-source-lock.json\",\n      \"docs/native-linux-clocksource-cyc2ns-v1.md\",\n      \"src/linux_clocksource_cyc2ns_v1.hepta\",\n      \"src/linux_time64_values_v1.hepta\",\n      \"tests/fixtures/linux_ktime_units_v1/generate_hia_selfhost.py.txt\",\n      \"tests/fixtures/linux_ktime_units_v1/hia_selfhost_signed.py.txt\",\n      \"tests/linux_clocksource_cyc2ns_v1_cases.py\",\n      \"tests/linux_clocksource_cyc2ns_v1_reference.py\",\n      \"tests/linux_clocksource_cyc2ns_v1_text.py\",\n      \"tests/linux_clocksource_delta_v1_text.py\",\n      \"tests/linux_reference/clocksource_cyc2ns_locked/include/linux/clocksource.h\",\n      \"tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_units_locked/include/linux/types.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h\",\n      \"tests/test_linux_clocksource_cyc2ns_v1.py\",\n      \"tools/author_linux_clocksource_cyc2ns_v1.py\"\n    ],\n    \"expected_tests\": 14,\n    \"source_commit\": \"f955b63efb95b891090e258785383ce2fcad6728\"\n  }\n}",
    "new": "{\n  \"ktime_order\": {\n    \"tests\": [\n      [\n        \"tests/test_linux_ktime_order_v1_models.py\",\n        \"KtimeOrderTests\",\n        19\n      ]\n    ],\n    \"expected_vectors\": 8475,\n    \"text_module\": \"linux_ktime_order_v1_text\",\n    \"evidence_env\": \"\",\n    \"evidence_kind\": \"EVIDENCE\",\n    \"input_paths\": [\n      \"compatibility/hia-link-disjoint-toolchain-lock.json\",\n      \"compatibility/native-linux-jiffies64-v1-abi.json\",\n      \"compatibility/native-linux-ktime-order-v1-abi.json\",\n      \"compatibility/native-linux-ktime-order-v1-linux-source-lock.json\",\n      \"docs/native-linux-ktime-order-v1.md\",\n      \"src/linux_ktime_order_v1.hepta\",\n      \"src/linux_time64_values_v1.hepta\",\n      \"tests/linux_ktime_order_v1_cases.py\",\n      \"tests/linux_ktime_order_v1_reference.py\",\n      \"tests/linux_ktime_order_v1_text.py\",\n      \"tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_units_locked/include/linux/ktime.h\",\n      \"tests/linux_reference/ktime_units_locked/include/linux/types.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h\",\n      \"tests/test_linux_ktime_order_v1_models.py\",\n      \"tools/author_linux_ktime_order_v1.py\"\n    ],\n    \"expected_tests\": 19\n  },\n  \"ktime_set\": {\n    \"tests\": [\n      [\n        \"tests/test_linux_ktime_set_v1.py\",\n        \"KtimeSetTests\",\n        14\n      ]\n    ],\n    \"expected_vectors\": 9498,\n    \"text_module\": \"linux_ktime_set_v1_text\",\n    \"evidence_env\": \"\",\n    \"evidence_kind\": \"EVIDENCE\",\n    \"input_paths\": [\n      \"compatibility/hia-link-disjoint-toolchain-lock.json\",\n      \"compatibility/native-linux-ktime-set-v1-abi.json\",\n      \"compatibility/native-linux-ktime-set-v1-linux-source-lock.json\",\n      \"docs/native-linux-ktime-set-v1.md\",\n      \"src/linux_ktime_order_v1.hepta\",\n      \"src/linux_ktime_set_v1.hepta\",\n      \"tests/fixtures/linux_ktime_units_v1/generate_hia_selfhost.py.txt\",\n      \"tests/fixtures/linux_ktime_units_v1/hia_selfhost_signed.py.txt\",\n      \"tests/linux_ktime_set_v1_cases.py\",\n      \"tests/linux_ktime_set_v1_reference.py\",\n      \"tests/linux_ktime_set_v1_text.py\",\n      \"tests/linux_reference/ktime_delta_locked/Documentation/atomic_t.txt\",\n      \"tests/linux_reference/ktime_delta_locked/Makefile\",\n      \"tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_units_locked/include/linux/ktime.h\",\n      \"tests/linux_reference/ktime_units_locked/include/linux/types.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h\",\n      \"tests/linux_reference/ktime_units_locked/include/vdso/time64.h\",\n      \"tests/linux_reference/time64_locked/include/linux/time64.h\",\n      \"tests/test_linux_ktime_set_v1.py\",\n      \"tools/author_linux_ktime_set_v1.py\"\n    ],\n    \"expected_tests\": 14\n  },\n  \"ktime_add_safe\": {\n    \"tests\": [\n      [\n        \"tests/test_linux_ktime_add_safe_v1.py\",\n        \"KtimeAddSafeTests\",\n        14\n      ]\n    ],\n    \"expected_vectors\": 12033,\n    \"text_module\": \"linux_ktime_add_safe_v1_text\",\n    \"evidence_env\": \"HEPTA_KTIME_ADD_SAFE_EVIDENCE\",\n    \"evidence_kind\": \"EVIDENCE\",\n    \"input_paths\": [\n      \"compatibility/hia-link-disjoint-toolchain-lock.json\",\n      \"compatibility/native-linux-ktime-add-safe-v1-abi.json\",\n      \"compatibility/native-linux-ktime-add-safe-v1-linux-source-lock.json\",\n      \"docs/native-linux-ktime-add-safe-v1.md\",\n      \"src/linux_ktime_add_safe_v1.hepta\",\n      \"src/linux_ktime_order_v1.hepta\",\n      \"tests/fixtures/linux_ktime_units_v1/generate_hia_selfhost.py.txt\",\n      \"tests/fixtures/linux_ktime_units_v1/hia_selfhost_signed.py.txt\",\n      \"tests/linux_ktime_add_safe_v1_cases.py\",\n      \"tests/linux_ktime_add_safe_v1_reference.py\",\n      \"tests/linux_ktime_add_safe_v1_text.py\",\n      \"tests/linux_reference/ktime_add_safe_locked/kernel/time/hrtimer.c\",\n      \"tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_units_locked/include/linux/ktime.h\",\n      \"tests/linux_reference/ktime_units_locked/include/linux/types.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h\",\n      \"tests/linux_reference/ktime_units_locked/include/vdso/time64.h\",\n      \"tests/linux_reference/time64_locked/include/linux/time64.h\",\n      \"tests/test_linux_ktime_add_safe_v1.py\",\n      \"tools/author_linux_ktime_add_safe_v1.py\"\n    ],\n    \"expected_tests\": 14\n  },\n  \"ktime_delta\": {\n    \"tests\": [\n      [\n        \"tests/test_author_linux_ktime_delta_v1.py\",\n        \"DeltaSource\",\n        12\n      ],\n      [\n        \"tests/test_linux_ktime_delta_v1_models.py\",\n        \"DeltaModels\",\n        14\n      ]\n    ],\n    \"expected_vectors\": 3314,\n    \"text_module\": \"\",\n    \"evidence_env\": \"\",\n    \"evidence_kind\": \"delta_globals\",\n    \"input_paths\": [\n      \"compatibility/hia-link-disjoint-toolchain-lock.json\",\n      \"compatibility/native-linux-ktime-delta-v1-abi.json\",\n      \"compatibility/native-linux-ktime-delta-v1-linux-source-lock.json\",\n      \"compatibility/native-linux-ktime-units-v1-abi.json\",\n      \"docs/native-linux-ktime-delta-v1.md\",\n      \"src/linux_ktime_delta_v1.hepta\",\n      \"src/linux_ktime_units_v1.hepta\",\n      \"tests/fixtures/linux_ktime_delta_v1/generate_hia_selfhost.py.txt\",\n      \"tests/fixtures/linux_ktime_delta_v1/hia_selfhost_signed.py.txt\",\n      \"tests/fixtures/linux_ktime_delta_v1/units_interpreter.py.txt\",\n      \"tests/linux_ktime_delta_v1_cases.py\",\n      \"tests/linux_ktime_delta_v1_interpreter.py\",\n      \"tests/linux_ktime_delta_v1_reference.py\",\n      \"tests/linux_reference/ktime_delta_locked/Documentation/atomic_t.txt\",\n      \"tests/linux_reference/ktime_delta_locked/Documentation/core-api/wrappers/atomic_t.rst\",\n      \"tests/linux_reference/ktime_delta_locked/Makefile\",\n      \"tests/linux_reference/ktime_delta_locked/arch/x86/include/uapi/asm/bitsperlong.h\",\n      \"tests/linux_reference/ktime_delta_locked/include/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/ktime_delta_locked/include/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_delta_locked/include/linux/ktime.h\",\n      \"tests/linux_reference/ktime_delta_locked/include/linux/types.h\",\n      \"tests/linux_reference/ktime_delta_locked/include/uapi/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/ktime_delta_locked/include/uapi/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_delta_locked/include/uapi/linux/types.h\",\n      \"tests/linux_reference/ktime_delta_locked/include/vdso/time64.h\",\n      \"tests/test_author_linux_ktime_delta_v1.py\",\n      \"tests/test_linux_ktime_delta_v1_models.py\",\n      \"tools/author_linux_ktime_delta_v1.py\"\n    ],\n    \"expected_tests\": 26\n  },\n  \"clocksource_delta\": {\n    \"tests\": [\n      [\n        \"tests/test_linux_clocksource_delta_v1.py\",\n        \"ClocksourceDeltaTests\",\n        9\n      ]\n    ],\n    \"expected_vectors\": 19900,\n    \"text_module\": \"linux_clocksource_delta_v1_text\",\n    \"evidence_env\": \"\",\n    \"evidence_kind\": \"EVIDENCE\",\n    \"input_paths\": [\n      \"compatibility/hia-link-disjoint-toolchain-lock.json\",\n      \"compatibility/native-linux-clocksource-delta-v1-abi.json\",\n      \"compatibility/native-linux-clocksource-delta-v1-linux-source-lock.json\",\n      \"docs/native-linux-clocksource-delta-v1.md\",\n      \"src/linux_clocksource_delta_v1.hepta\",\n      \"src/linux_ktime_order_v1.hepta\",\n      \"tests/fixtures/linux_ktime_units_v1/generate_hia_selfhost.py.txt\",\n      \"tests/fixtures/linux_ktime_units_v1/hia_selfhost_signed.py.txt\",\n      \"tests/linux_clocksource_delta_v1_cases.py\",\n      \"tests/linux_clocksource_delta_v1_reference.py\",\n      \"tests/linux_clocksource_delta_v1_text.py\",\n      \"tests/linux_reference/clocksource_delta_locked/kernel/time/timekeeping_internal.h\",\n      \"tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_units_locked/include/linux/types.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h\",\n      \"tests/test_linux_clocksource_delta_v1.py\",\n      \"tools/author_linux_clocksource_delta_v1.py\"\n    ],\n    \"expected_tests\": 9\n  },\n  \"clocksource_cyc2ns\": {\n    \"tests\": [\n      [\n        \"tests/test_linux_clocksource_cyc2ns_v1.py\",\n        \"ClocksourceCyc2nsTests\",\n        14\n      ]\n    ],\n    \"expected_vectors\": 4964,\n    \"text_module\": \"linux_clocksource_cyc2ns_v1_text\",\n    \"evidence_env\": \"\",\n    \"evidence_kind\": \"EVIDENCE\",\n    \"input_paths\": [\n      \"compatibility/hia-link-disjoint-toolchain-lock.json\",\n      \"compatibility/native-linux-clocksource-cyc2ns-v1-abi.json\",\n      \"compatibility/native-linux-clocksource-cyc2ns-v1-linux-source-lock.json\",\n      \"docs/native-linux-clocksource-cyc2ns-v1.md\",\n      \"src/linux_clocksource_cyc2ns_v1.hepta\",\n      \"src/linux_time64_values_v1.hepta\",\n      \"tests/fixtures/linux_ktime_units_v1/generate_hia_selfhost.py.txt\",\n      \"tests/fixtures/linux_ktime_units_v1/hia_selfhost_signed.py.txt\",\n      \"tests/linux_clocksource_cyc2ns_v1_cases.py\",\n      \"tests/linux_clocksource_cyc2ns_v1_reference.py\",\n      \"tests/linux_clocksource_cyc2ns_v1_text.py\",\n      \"tests/linux_clocksource_delta_v1_text.py\",\n      \"tests/linux_reference/clocksource_cyc2ns_locked/include/linux/clocksource.h\",\n      \"tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_units_locked/include/linux/types.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h\",\n      \"tests/test_linux_clocksource_cyc2ns_v1.py\",\n      \"tools/author_linux_clocksource_cyc2ns_v1.py\"\n    ],\n    \"expected_tests\": 14,\n    \"source_commit\": \"f955b63efb95b891090e258785383ce2fcad6728\"\n  },\n  \"clock_mult_shift\": {\n    \"tests\": [\n      [\n        \"tests/test_author_linux_clock_mult_shift_v1.py\",\n        \"ClockMultShiftAuthorControls\",\n        10\n      ],\n      [\n        \"tests/test_linux_clock_mult_shift_v1.py\",\n        \"ClockMultShiftControls\",\n        14\n      ]\n    ],\n    \"expected_vectors\": 2178,\n    \"text_module\": \"linux_clock_mult_shift_v1_text\",\n    \"evidence_env\": \"HEPTA_CLOCK_MULT_CONTROL_WORK\",\n    \"evidence_kind\": \"mult_shift_globals\",\n    \"input_paths\": [\n      \"compatibility/hia-link-disjoint-toolchain-lock.json\",\n      \"compatibility/native-linux-clock-mult-shift-v1-abi.json\",\n      \"compatibility/native-linux-clock-mult-shift-v1-linux-source-lock.json\",\n      \"compatibility/native-linux-clocksource-cyc2ns-v1-abi.json\",\n      \"docs/native-linux-clock-mult-shift-v1.md\",\n      \"src/linux_clock_mult_shift_v1.hepta\",\n      \"tests/fixtures/linux_clock_mult_shift_v1/linux_ktime_units_v1.hepta.txt\",\n      \"tests/linux_clock_mult_shift_v1_cases.py\",\n      \"tests/linux_clock_mult_shift_v1_reference.py\",\n      \"tests/linux_clock_mult_shift_v1_text.py\",\n      \"tests/linux_reference/clock_mult_shift_locked/arch/x86/include/asm/div64.h\",\n      \"tests/linux_reference/clock_mult_shift_locked/include/asm-generic/div64.h\",\n      \"tests/linux_reference/clock_mult_shift_locked/kernel/time/clocksource.c\",\n      \"tests/linux_reference/clocksource_cyc2ns_locked/include/linux/clocksource.h\",\n      \"tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_units_locked/include/linux/types.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h\",\n      \"tests/test_author_linux_clock_mult_shift_v1.py\",\n      \"tests/test_linux_clock_mult_shift_v1.py\",\n      \"tools/author_linux_clock_mult_shift_v1.py\"\n    ],\n    \"expected_tests\": 24,\n    \"source_commit\": \"af6e10858a9cce163da9afbdfb676c46fcf1adff\"\n  }\n}",
    "count": 1
  },
  {
    "old": "{\n  \"compatibility/hia-link-disjoint-toolchain-lock.json\": {\n    \"bytes\": 4436,\n    \"mode\": 420,\n    \"sha256\": \"c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04\",\n    \"git_blob\": \"a4b8a2a59ba99c11187cd93c8b0ca402088cd28f\"\n  },\n  \"compatibility/native-linux-jiffies64-v1-abi.json\": {\n    \"bytes\": 8537,\n    \"mode\": 420,\n    \"sha256\": \"9ac3d9eb75358a5a9ef97c400f912e1d57f0953d23a1ee7611fdb927f08efe0c\",\n    \"git_blob\": \"e74305e0da57fde8f6985e6f80996251d2d85c68\"\n  },\n  \"compatibility/native-linux-ktime-order-v1-abi.json\": {\n    \"bytes\": 5078,\n    \"mode\": 420,\n    \"sha256\": \"3be4b1315f3acdcd9bb9d19f2fff206c11e576c1dc1d7ce5cce03dc9d36186e8\",\n    \"git_blob\": \"327b01bd195d4e446e854519caeed5394ee3a0f4\"\n  },\n  \"compatibility/native-linux-ktime-order-v1-linux-source-lock.json\": {\n    \"bytes\": 4592,\n    \"mode\": 420,\n    \"sha256\": \"8c1bf201044020303973b890cff38c7f49ffc225c4152da9a6c9a4ee0f8ef1d1\",\n    \"git_blob\": \"d458c19067be5885d77e7ead58beae2fdc7f4793\"\n  },\n  \"docs/native-linux-ktime-order-v1.md\": {\n    \"bytes\": 7119,\n    \"mode\": 420,\n    \"sha256\": \"0e2c861b8007c0a7d942eb07166673cfa72c974ee256716809fb4d56d573c536\",\n    \"git_blob\": \"dc5923f9112cf11d1db98c829ea50e52bca86bb2\"\n  },\n  \"src/linux_ktime_order_v1.hepta\": {\n    \"bytes\": 1589,\n    \"mode\": 420,\n    \"sha256\": \"dd79981d3932688d9b459a699bbdd5470b4e36e4c980f0a947d972c5a113e5ce\",\n    \"git_blob\": \"75c9d406932ce08f9b860eca087eb98d181d1707\"\n  },\n  \"src/linux_time64_values_v1.hepta\": {\n    \"bytes\": 19589,\n    \"mode\": 420,\n    \"sha256\": \"5c774fd235bb253655835e7237235f3e8dc3f885b59708d52edfcb4fd84982f1\",\n    \"git_blob\": \"e47232fcc904c97aa5c8feffaf68f7e855a2cfc0\"\n  },\n  \"tests/linux_ktime_order_v1_cases.py\": {\n    \"bytes\": 3254,\n    \"mode\": 420,\n    \"sha256\": \"3f22a68985981a8606910db617af8e4bd2156f62cd72d5315ea51f1a0dc8425c\",\n    \"git_blob\": \"0e111c071d65ee6df8a0d1e4b19fc0ea2ba42374\"\n  },\n  \"tests/linux_ktime_order_v1_reference.py\": {\n    \"bytes\": 1701,\n    \"mode\": 420,\n    \"sha256\": \"89a0cfbb296b85d14cd462cd147e55fbc3a2729e2081aaa1f64d95101edebf95\",\n    \"git_blob\": \"cca16992976d79fc277cb335b28f927390863e7b\"\n  },\n  \"tests/linux_ktime_order_v1_text.py\": {\n    \"bytes\": 10415,\n    \"mode\": 420,\n    \"sha256\": \"7a2493c084239f2efbee2ddce5a204fa4008d2bed76b7e30310a1ea0591f8403\",\n    \"git_blob\": \"b3a2966ff488aa31e6b71286f534ff658a8d62ee\"\n  },\n  \"tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h\": {\n    \"bytes\": 863,\n    \"mode\": 420,\n    \"sha256\": \"6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a\",\n    \"git_blob\": \"a248545f1e18ca3919a3971fa2df23ec09194807\"\n  },\n  \"tests/linux_reference/ktime_units_locked/include/linux/ktime.h\": {\n    \"bytes\": 5542,\n    \"mode\": 420,\n    \"sha256\": \"760577ab19ee8552aeb822ae1a1114b0caa3b5e6e821063eb52b1fc4f2d6816a\",\n    \"git_blob\": \"f247e564602fcc0614d8f1cf08e340dfa280c381\"\n  },\n  \"tests/linux_reference/ktime_units_locked/include/linux/types.h\": {\n    \"bytes\": 7039,\n    \"mode\": 420,\n    \"sha256\": \"d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6\",\n    \"git_blob\": \"53e0adca4b9fb516e5b7bbcaadeced855fa567b2\"\n  },\n  \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h\": {\n    \"bytes\": 879,\n    \"mode\": 420,\n    \"sha256\": \"faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc\",\n    \"git_blob\": \"1ed06964257c384b9a8cb0df90a650d043f8f232\"\n  },\n  \"tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h\": {\n    \"bytes\": 2035,\n    \"mode\": 420,\n    \"sha256\": \"f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd\",\n    \"git_blob\": \"48b933938877d95d6c2a412ed2d7b2e62ace2797\"\n  },\n  \"tests/test_linux_ktime_order_v1_models.py\": {\n    \"bytes\": 16800,\n    \"mode\": 420,\n    \"sha256\": \"4a871fe6ba01fbe26a8bd06b45a749cd90884c369f3d3fd1e192cfafa54b8828\",\n    \"git_blob\": \"3a67c6fb2875b6b08a6dd8ef9ebbec339f519068\"\n  },\n  \"tools/author_linux_ktime_order_v1.py\": {\n    \"bytes\": 16489,\n    \"mode\": 420,\n    \"sha256\": \"89fa315d31c89f45d4fc424558464c38c292423afc943cc5c6c35b4ca6b3c7a4\",\n    \"git_blob\": \"fb1bd8dc157ab1cdc1145e2fa9775ed735787060\"\n  },\n  \"compatibility/native-linux-ktime-set-v1-abi.json\": {\n    \"bytes\": 1981,\n    \"mode\": 420,\n    \"sha256\": \"30c4f7be43bd93604a59b25cb3bde00af7680b60d40f56a7e75e465bdf44ec96\",\n    \"git_blob\": \"e8d424ab770064e6b2fc53418294469375e52a68\"\n  },\n  \"compatibility/native-linux-ktime-set-v1-linux-source-lock.json\": {\n    \"bytes\": 8685,\n    \"mode\": 420,\n    \"sha256\": \"f136a71f9b7150170832ac7f6d318cb6a343b031d6c4b4953f4e04a4d6073b2c\",\n    \"git_blob\": \"1fcea1a714d3d8570c1072dd96b2dc4f5d9263c1\"\n  },\n  \"docs/native-linux-ktime-set-v1.md\": {\n    \"bytes\": 2849,\n    \"mode\": 420,\n    \"sha256\": \"daccfe54f68e861fab294a7e21d8f08cd5cb374dd2c4cfaa6715038c63d669d8\",\n    \"git_blob\": \"d79527697f3b5fed085db890309e7ab4bca096d8\"\n  },\n  \"src/linux_ktime_set_v1.hepta\": {\n    \"bytes\": 783,\n    \"mode\": 420,\n    \"sha256\": \"a92c713d265e1d10cfbbf9a3f99e00b7bbbf2eb1aeb21984836c44acfd825d2e\",\n    \"git_blob\": \"7a8d29052afeaf15b689fadb4c88492e9b14e909\"\n  },\n  \"tests/fixtures/linux_ktime_units_v1/generate_hia_selfhost.py.txt\": {\n    \"bytes\": 86483,\n    \"mode\": 420,\n    \"sha256\": \"3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0\",\n    \"git_blob\": \"5a509c2592420c6fcb869be2dc41da2e1630a419\"\n  },\n  \"tests/fixtures/linux_ktime_units_v1/hia_selfhost_signed.py.txt\": {\n    \"bytes\": 3642,\n    \"mode\": 420,\n    \"sha256\": \"eb3140aed200e975f613b68b9e4d386dd3a8343596439dfa747646e93c40b555\",\n    \"git_blob\": \"d831a704c6e21eb9d2bcf145d18a229c53916b5d\"\n  },\n  \"tests/linux_ktime_set_v1_cases.py\": {\n    \"bytes\": 1888,\n    \"mode\": 420,\n    \"sha256\": \"b3d27e169eba64f328a7317614bd8a65ca5e1639d154dda2eac54dfc02ede39d\",\n    \"git_blob\": \"18ecc46f1d93d895ba77cd945788a4ecfbabb136\"\n  },\n  \"tests/linux_ktime_set_v1_reference.py\": {\n    \"bytes\": 958,\n    \"mode\": 420,\n    \"sha256\": \"7ce0a5bc12e841a68cb168744ef74a6059175f70b9e9908f393ee38402bb654c\",\n    \"git_blob\": \"e4f0e46cf1c2e41f0fa3373c2307d1f578e851a3\"\n  },\n  \"tests/linux_ktime_set_v1_text.py\": {\n    \"bytes\": 10458,\n    \"mode\": 420,\n    \"sha256\": \"90ade3e48d5f3775c3b70b398daf9fad7fa62d6c93f88ac5fbf1c716bd0ddc95\",\n    \"git_blob\": \"2a907e45adbe54dc8f18d6edd48cb3c3694c739c\"\n  },\n  \"tests/linux_reference/ktime_delta_locked/Documentation/atomic_t.txt\": {\n    \"bytes\": 10220,\n    \"mode\": 420,\n    \"sha256\": \"717673f723f57ea07ca03d919e2a21e8fc2ce8c8808d3a1c6a9c36ae79885fe0\",\n    \"git_blob\": \"bee3b1bca9a7b46bcf9911f036c3280e77b4405a\"\n  },\n  \"tests/linux_reference/ktime_delta_locked/Makefile\": {\n    \"bytes\": 81061,\n    \"mode\": 420,\n    \"sha256\": \"a22fc6cb004a4379d2675514a9b90d3a13798d1d9284690ca80253b54c4a8d77\",\n    \"git_blob\": \"05c5b682ad50889915dcd3dd242e9eb00ae5d4a8\"\n  },\n  \"tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h\": {\n    \"bytes\": 321,\n    \"mode\": 420,\n    \"sha256\": \"8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43\",\n    \"git_blob\": \"5d72c84588388793d0d54a21b8252c48af3347d6\"\n  },\n  \"tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h\": {\n    \"bytes\": 1466,\n    \"mode\": 420,\n    \"sha256\": \"58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b\",\n    \"git_blob\": \"90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0\"\n  },\n  \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h\": {\n    \"bytes\": 1107,\n    \"mode\": 420,\n    \"sha256\": \"fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6\",\n    \"git_blob\": \"fadb3f857f2855db40dca88333d977e6a51b4c11\"\n  },\n  \"tests/linux_reference/ktime_units_locked/include/vdso/time64.h\": {\n    \"bytes\": 426,\n    \"mode\": 420,\n    \"sha256\": \"7bea2fb74771207f25d0d7659867388c65b74479e0aa7903c4ad0c7e8fac5834\",\n    \"git_blob\": \"b40cfa2aa33c8dea1aa431cdf7af97ab45b7f9fb\"\n  },\n  \"tests/linux_reference/time64_locked/include/linux/time64.h\": {\n    \"bytes\": 4793,\n    \"mode\": 420,\n    \"sha256\": \"4cc08243de589f85df68411aa998af561e77fb7c3ed024dfc2ed7738606ce1b1\",\n    \"git_blob\": \"9934331c7b86b7fb981c7aec0494ac2f5e72977e\"\n  },\n  \"tests/test_linux_ktime_set_v1.py\": {\n    \"bytes\": 15711,\n    \"mode\": 420,\n    \"sha256\": \"418b0aea1cce30ea2ef613da7ef487c2fc0aaf4787fede804b17612c2f143fc7\",\n    \"git_blob\": \"2bee0808394e004c25486ea62ac59f9a2cf6a162\"\n  },\n  \"tools/author_linux_ktime_set_v1.py\": {\n    \"bytes\": 17333,\n    \"mode\": 420,\n    \"sha256\": \"1129dc062be42f3db083ddd5c8d9fd437a3a5d765e663e3c3bf939f9b6dcd03f\",\n    \"git_blob\": \"a85546e2cf12bb09ae96f5358ccdece414d94fb8\"\n  },\n  \"compatibility/native-linux-ktime-add-safe-v1-abi.json\": {\n    \"bytes\": 1823,\n    \"mode\": 420,\n    \"sha256\": \"dd42312729fb78557c8a03dc646c9039bf31c04c1c2d902770e3021701342110\",\n    \"git_blob\": \"fd382934400a01c92e82bd1309508b84a5634396\"\n  },\n  \"compatibility/native-linux-ktime-add-safe-v1-linux-source-lock.json\": {\n    \"bytes\": 8256,\n    \"mode\": 420,\n    \"sha256\": \"4ef6fe7ba245cd8ab38f1f6eae49462c89478005ca697e0181f518f0dbe10097\",\n    \"git_blob\": \"df82d3a449b766c06291ef2b9ec5e224c851d4ec\"\n  },\n  \"docs/native-linux-ktime-add-safe-v1.md\": {\n    \"bytes\": 6259,\n    \"mode\": 420,\n    \"sha256\": \"c8314cc64125ede64a8f8051c28382460c5cbe4ef6f2d71bff08d1483574df02\",\n    \"git_blob\": \"7fc095084ae6fba563aac9f1a663545a5151356b\"\n  },\n  \"src/linux_ktime_add_safe_v1.hepta\": {\n    \"bytes\": 1188,\n    \"mode\": 420,\n    \"sha256\": \"e00c810fb366814c6f401cfbaece8d8b17390704a6defe66f98b6244e27650d0\",\n    \"git_blob\": \"4e53a2202828dd3503eb8a18dbed42c368c47b97\"\n  },\n  \"tests/linux_ktime_add_safe_v1_cases.py\": {\n    \"bytes\": 1776,\n    \"mode\": 420,\n    \"sha256\": \"f8fa680b81783265c6c3b62b84f84949c73734d0b916d798fca6c727304ddbfe\",\n    \"git_blob\": \"4dfc94c5747061dc3f2d9005372f56a77128d77d\"\n  },\n  \"tests/linux_ktime_add_safe_v1_reference.py\": {\n    \"bytes\": 899,\n    \"mode\": 420,\n    \"sha256\": \"a169726d4f9b5193bab5d968fb0cf05a9cc56f488128007e9755b0e13d8d6494\",\n    \"git_blob\": \"2fb4906dff979ba8cebe16ced915663837af124b\"\n  },\n  \"tests/linux_ktime_add_safe_v1_text.py\": {\n    \"bytes\": 10319,\n    \"mode\": 420,\n    \"sha256\": \"696abcbfc48dff698244c8d74a119d442d057020473326d019149cbbe81f9c0d\",\n    \"git_blob\": \"946c2b7b371eeb6470b4ac9e96a7c67602f87718\"\n  },\n  \"tests/linux_reference/ktime_add_safe_locked/kernel/time/hrtimer.c\": {\n    \"bytes\": 79019,\n    \"mode\": 420,\n    \"sha256\": \"c0d90e9ca887aade1f4173b8a1ba0f24464bcc458cc18472bd6652bd60c93991\",\n    \"git_blob\": \"cbf1693c86b3873f6ac5ed04bae7edccee485f88\"\n  },\n  \"tests/test_linux_ktime_add_safe_v1.py\": {\n    \"bytes\": 16283,\n    \"mode\": 420,\n    \"sha256\": \"3293db2044729044df17309296d6e312e7ca35c1d31ce70cd4a2beab703d0709\",\n    \"git_blob\": \"a100cbaa630b8983688491def3785d2188cb734f\"\n  },\n  \"tools/author_linux_ktime_add_safe_v1.py\": {\n    \"bytes\": 17133,\n    \"mode\": 420,\n    \"sha256\": \"ce3c8fb2010e54c6d79f45c109e1c0ae6ed04b9a4fd5d9691f03d7251e1d90b2\",\n    \"git_blob\": \"b357d7a79a4e66dff6cf2718a0490c4df2909e8d\"\n  },\n  \"compatibility/native-linux-ktime-delta-v1-abi.json\": {\n    \"bytes\": 7113,\n    \"mode\": 420,\n    \"sha256\": \"1fe140a81a2c792ef9b89daf91f0fb73bbfa3dd7966c5524817356c99667b6eb\",\n    \"git_blob\": \"b39dca8faf6a7acbc44ae188673929118eaf7a05\"\n  },\n  \"compatibility/native-linux-ktime-delta-v1-linux-source-lock.json\": {\n    \"bytes\": 6780,\n    \"mode\": 420,\n    \"sha256\": \"0f8391ab88c0e3d9c388f5784ad4835af556634b1946c684bc95b67df7068ad3\",\n    \"git_blob\": \"1ba54abcc85a8e65393874f027d2ff1754bfb0b1\"\n  },\n  \"compatibility/native-linux-ktime-units-v1-abi.json\": {\n    \"bytes\": 5845,\n    \"mode\": 420,\n    \"sha256\": \"98865ba52eb5dabfde8b2ec0251a0907b95cab3760ffffec03caeb8262e3c312\",\n    \"git_blob\": \"cb580b9b44493a3af2bf58a7c5441c7169070ab3\"\n  },\n  \"docs/native-linux-ktime-delta-v1.md\": {\n    \"bytes\": 7844,\n    \"mode\": 420,\n    \"sha256\": \"870a42c210c76f267ecc9e97170b651ac9481349eed893ca5b44bc6622e84421\",\n    \"git_blob\": \"a4a91aa5a8ff02ca1bb756c5a72a84c334c3fe24\"\n  },\n  \"src/linux_ktime_delta_v1.hepta\": {\n    \"bytes\": 5776,\n    \"mode\": 420,\n    \"sha256\": \"0d1cb950649d913f66f0aecfdb9a20c143842ea7ae7010e42ab4f8c25fc8ce2e\",\n    \"git_blob\": \"768d887f966b3dae1214a7a60f8858dee6251fa5\"\n  },\n  \"src/linux_ktime_units_v1.hepta\": {\n    \"bytes\": 5278,\n    \"mode\": 420,\n    \"sha256\": \"79a65870741481189201a10d1cf5eac1d43d267ff88f1868353e16831648f36d\",\n    \"git_blob\": \"6596b3f8b21e83a563569c7aa0aee4a995cccbdd\"\n  },\n  \"tests/fixtures/linux_ktime_delta_v1/generate_hia_selfhost.py.txt\": {\n    \"bytes\": 86483,\n    \"mode\": 420,\n    \"sha256\": \"3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0\",\n    \"git_blob\": \"5a509c2592420c6fcb869be2dc41da2e1630a419\"\n  },\n  \"tests/fixtures/linux_ktime_delta_v1/hia_selfhost_signed.py.txt\": {\n    \"bytes\": 3642,\n    \"mode\": 420,\n    \"sha256\": \"eb3140aed200e975f613b68b9e4d386dd3a8343596439dfa747646e93c40b555\",\n    \"git_blob\": \"d831a704c6e21eb9d2bcf145d18a229c53916b5d\"\n  },\n  \"tests/fixtures/linux_ktime_delta_v1/units_interpreter.py.txt\": {\n    \"bytes\": 12525,\n    \"mode\": 420,\n    \"sha256\": \"ebeb0a0ce499d858d5c704e6bd4bd98a19ecb8d39e8d852a02ff292284a6b1e8\",\n    \"git_blob\": \"2ad646632fb785ad0b105103596a2380d41f731d\"\n  },\n  \"tests/linux_ktime_delta_v1_cases.py\": {\n    \"bytes\": 4413,\n    \"mode\": 420,\n    \"sha256\": \"4393f3a311ad8636ec5ac26721eae6d424a59f20cad3569182d942c795387e68\",\n    \"git_blob\": \"4c7289de026ebef8925742426fb70cf6985dae50\"\n  },\n  \"tests/linux_ktime_delta_v1_interpreter.py\": {\n    \"bytes\": 12586,\n    \"mode\": 420,\n    \"sha256\": \"f4054514b03f75e3c4f22bf7fe4af408c497e71b3ab7456c469520efa9a46b70\",\n    \"git_blob\": \"188b17d901bb1f500d3da285d8ce9e8b28b9d9c4\"\n  },\n  \"tests/linux_ktime_delta_v1_reference.py\": {\n    \"bytes\": 2471,\n    \"mode\": 420,\n    \"sha256\": \"625bf0567ac65fc93a25070fda19bc772a9693e519561c185ce547381d399327\",\n    \"git_blob\": \"4f64f17e8735e67b4b186a68d943412add5742f7\"\n  },\n  \"tests/linux_reference/ktime_delta_locked/Documentation/core-api/wrappers/atomic_t.rst\": {\n    \"bytes\": 321,\n    \"mode\": 420,\n    \"sha256\": \"80a32b6b052d30b3ae87b500275e2f5b8b3243ee5e91cea9ad5909b21bdd7b10\",\n    \"git_blob\": \"ed109a964c778914d0b1641d201f65cb6e94ea8c\"\n  },\n  \"tests/linux_reference/ktime_delta_locked/arch/x86/include/uapi/asm/bitsperlong.h\": {\n    \"bytes\": 321,\n    \"mode\": 420,\n    \"sha256\": \"8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43\",\n    \"git_blob\": \"5d72c84588388793d0d54a21b8252c48af3347d6\"\n  },\n  \"tests/linux_reference/ktime_delta_locked/include/asm-generic/bitsperlong.h\": {\n    \"bytes\": 1466,\n    \"mode\": 420,\n    \"sha256\": \"58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b\",\n    \"git_blob\": \"90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0\"\n  },\n  \"tests/linux_reference/ktime_delta_locked/include/asm-generic/int-ll64.h\": {\n    \"bytes\": 863,\n    \"mode\": 420,\n    \"sha256\": \"6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a\",\n    \"git_blob\": \"a248545f1e18ca3919a3971fa2df23ec09194807\"\n  },\n  \"tests/linux_reference/ktime_delta_locked/include/linux/ktime.h\": {\n    \"bytes\": 5542,\n    \"mode\": 420,\n    \"sha256\": \"760577ab19ee8552aeb822ae1a1114b0caa3b5e6e821063eb52b1fc4f2d6816a\",\n    \"git_blob\": \"f247e564602fcc0614d8f1cf08e340dfa280c381\"\n  },\n  \"tests/linux_reference/ktime_delta_locked/include/linux/types.h\": {\n    \"bytes\": 7039,\n    \"mode\": 420,\n    \"sha256\": \"d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6\",\n    \"git_blob\": \"53e0adca4b9fb516e5b7bbcaadeced855fa567b2\"\n  },\n  \"tests/linux_reference/ktime_delta_locked/include/uapi/asm-generic/bitsperlong.h\": {\n    \"bytes\": 1107,\n    \"mode\": 420,\n    \"sha256\": \"fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6\",\n    \"git_blob\": \"fadb3f857f2855db40dca88333d977e6a51b4c11\"\n  },\n  \"tests/linux_reference/ktime_delta_locked/include/uapi/asm-generic/int-ll64.h\": {\n    \"bytes\": 879,\n    \"mode\": 420,\n    \"sha256\": \"faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc\",\n    \"git_blob\": \"1ed06964257c384b9a8cb0df90a650d043f8f232\"\n  },\n  \"tests/linux_reference/ktime_delta_locked/include/uapi/linux/types.h\": {\n    \"bytes\": 2035,\n    \"mode\": 420,\n    \"sha256\": \"f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd\",\n    \"git_blob\": \"48b933938877d95d6c2a412ed2d7b2e62ace2797\"\n  },\n  \"tests/linux_reference/ktime_delta_locked/include/vdso/time64.h\": {\n    \"bytes\": 426,\n    \"mode\": 420,\n    \"sha256\": \"7bea2fb74771207f25d0d7659867388c65b74479e0aa7903c4ad0c7e8fac5834\",\n    \"git_blob\": \"b40cfa2aa33c8dea1aa431cdf7af97ab45b7f9fb\"\n  },\n  \"tests/test_author_linux_ktime_delta_v1.py\": {\n    \"bytes\": 11257,\n    \"mode\": 420,\n    \"sha256\": \"946cf67e9e75be732dd5445007dc66a74569f58e64d28ac591252f820514dea7\",\n    \"git_blob\": \"83e5ce5724208c5133cf64613c26c3668d8ec421\"\n  },\n  \"tests/test_linux_ktime_delta_v1_models.py\": {\n    \"bytes\": 13936,\n    \"mode\": 420,\n    \"sha256\": \"79bd23bef1f07b5435524c4ffb76a802ee4019de70f3225fc70b08b36a37f1ae\",\n    \"git_blob\": \"81bc3b183beb4f9415204b99de3c12d4aabde9a6\"\n  },\n  \"tools/author_linux_ktime_delta_v1.py\": {\n    \"bytes\": 21993,\n    \"mode\": 420,\n    \"sha256\": \"bf6fe9c7bf76ad218166429bbb2e3915eea8c4640c644b4d1e3bfc743ac8fd61\",\n    \"git_blob\": \"bb1bdf010bfb6262e264d1151ebc51114c3262a7\"\n  },\n  \"compatibility/native-linux-clocksource-delta-v1-abi.json\": {\n    \"bytes\": 1958,\n    \"mode\": 420,\n    \"sha256\": \"84573af68ef30e0cec5a2a32e6cdbe562c8560554c152f68ebcb00a877922ac1\",\n    \"git_blob\": \"b5236dfdd598d39976c6779da83df2c9500edcc8\"\n  },\n  \"compatibility/native-linux-clocksource-delta-v1-linux-source-lock.json\": {\n    \"bytes\": 5296,\n    \"mode\": 420,\n    \"sha256\": \"9b750b830970bef7435ca2bbbf8b08d0bf157339e5fec87031f22692622fde33\",\n    \"git_blob\": \"c9601754106462255eb62f87aa3526e45b4e1ca5\"\n  },\n  \"docs/native-linux-clocksource-delta-v1.md\": {\n    \"bytes\": 2644,\n    \"mode\": 420,\n    \"sha256\": \"9b08bfa83aa6d833e689dfdd78541902d5d76051cbfdfbf09018e4b21bda1fdf\",\n    \"git_blob\": \"e7299be4a364b72cb98db32b6665d7a237ee6732\"\n  },\n  \"src/linux_clocksource_delta_v1.hepta\": {\n    \"bytes\": 546,\n    \"mode\": 420,\n    \"sha256\": \"7ecf689a3ca07103c61ffcf28ec084d24f23cf8e78c908f5a279c04f64c2b83f\",\n    \"git_blob\": \"8d8d4ee7d3db4efe763b5f53ae9567dbccfdb3e7\"\n  },\n  \"tests/linux_clocksource_delta_v1_cases.py\": {\n    \"bytes\": 1864,\n    \"mode\": 420,\n    \"sha256\": \"32ce5a75e11dd10e60faaf203bcb97f9c263ecf9b9c22c11eccc80426f811f74\",\n    \"git_blob\": \"2cbe7b5c86b66044911662cb73d16446f5126470\"\n  },\n  \"tests/linux_clocksource_delta_v1_reference.py\": {\n    \"bytes\": 1122,\n    \"mode\": 420,\n    \"sha256\": \"eab108bd4b6373f16a4d92ddadf8a500faeacd3162cffd252bab83b55e73a07b\",\n    \"git_blob\": \"d20a66b077da20b0ca88f1848b89494cf1679cb1\"\n  },\n  \"tests/linux_clocksource_delta_v1_text.py\": {\n    \"bytes\": 10576,\n    \"mode\": 420,\n    \"sha256\": \"f220c5fa5038b0608c516ea14549bebf284ffcc69775be6c7fdcb13835a8266e\",\n    \"git_blob\": \"898281b8e0fa1b658c305a270a4d57895ebd4b12\"\n  },\n  \"tests/linux_reference/clocksource_delta_locked/kernel/time/timekeeping_internal.h\": {\n    \"bytes\": 1579,\n    \"mode\": 420,\n    \"sha256\": \"191768f481fb5bbf1ca6e146332e8fdd80df3a0fa0d7185b8f370d4b23b50b83\",\n    \"git_blob\": \"6d719b8e5ea2d5516948ddb1ac3bba291b50b8ba\"\n  },\n  \"tests/test_linux_clocksource_delta_v1.py\": {\n    \"bytes\": 14819,\n    \"mode\": 420,\n    \"sha256\": \"da53dc5f953b7675456ceed495362dd7184ee49007aff0b98b1e10152ebcbbe8\",\n    \"git_blob\": \"6366bc3b5b280bf5e2ceecf72bb97b033250a7ca\"\n  },\n  \"tools/author_linux_clocksource_delta_v1.py\": {\n    \"bytes\": 14136,\n    \"mode\": 420,\n    \"sha256\": \"570ac1de2b491bd34b5c244a935237ad1eb1a095f2b0dbf889e7d2e823cb478e\",\n    \"git_blob\": \"17eb8b57517789bab0993a4ead7550fa499fde48\"\n  },\n  \"compatibility/native-linux-clocksource-cyc2ns-v1-abi.json\": {\n    \"bytes\": 2973,\n    \"mode\": 420,\n    \"sha256\": \"bed9b165a1c7ca5e3105d56f7239d6a3ddb829426d9e7e2d09b589cdce4a4150\",\n    \"git_blob\": \"bb6b38d8b9ecb3ebb8f195247ce8ba5a63d53500\"\n  },\n  \"compatibility/native-linux-clocksource-cyc2ns-v1-linux-source-lock.json\": {\n    \"bytes\": 5298,\n    \"mode\": 420,\n    \"sha256\": \"343a88812d559157e098a84ea0af85ebce3179e8f7f2ab6db3786bdce74cb14c\",\n    \"git_blob\": \"9de6dd9520106f10184076fedc438be8d8f197f5\"\n  },\n  \"docs/native-linux-clocksource-cyc2ns-v1.md\": {\n    \"bytes\": 7006,\n    \"mode\": 420,\n    \"sha256\": \"2c706f54639f1af80ccc184c8e31cf58e9e621b1b1cd6f1fe68873a164796bd7\",\n    \"git_blob\": \"553bdbd844eff25d49d9981e1c745eb745a3ea1e\"\n  },\n  \"src/linux_clocksource_cyc2ns_v1.hepta\": {\n    \"bytes\": 3211,\n    \"mode\": 420,\n    \"sha256\": \"9bf22d6e01e0fc6b70f6c8f1b9ef84989212a9b5bf7f1dcdcce7cd652bfdaec6\",\n    \"git_blob\": \"e750186f18bfbd4c9b5db7e8a6991291c17f4e3e\"\n  },\n  \"tests/linux_clocksource_cyc2ns_v1_cases.py\": {\n    \"bytes\": 2777,\n    \"mode\": 420,\n    \"sha256\": \"91b257542cd6a6571185f8399fb39f9c871837acee6b4a70146d98c7b5bad6b9\",\n    \"git_blob\": \"ac782f53bba52ea87aa9e17e00136189eead2cd7\"\n  },\n  \"tests/linux_clocksource_cyc2ns_v1_reference.py\": {\n    \"bytes\": 1494,\n    \"mode\": 420,\n    \"sha256\": \"c44ada1071d18ce5e3ef03c1dd4abb05eced3a742fda0ab2cbf3f432cd8aa531\",\n    \"git_blob\": \"2b2b75b8ad445206f80c24199ac2b85fd0a4c5c3\"\n  },\n  \"tests/linux_clocksource_cyc2ns_v1_text.py\": {\n    \"bytes\": 13476,\n    \"mode\": 420,\n    \"sha256\": \"11197b8afd8f6808f70814048968fc4f294ba4065e7e9ae6c8af6434395cc5c3\",\n    \"git_blob\": \"eb5c47d4fda3972517bf62c676fcf30f2bc0f705\"\n  },\n  \"tests/linux_reference/clocksource_cyc2ns_locked/include/linux/clocksource.h\": {\n    \"bytes\": 11900,\n    \"mode\": 420,\n    \"sha256\": \"1ee6bfd650f9a7daa0fd566336860a525338046eb9ffa46ebc5762dbf8ce4d97\",\n    \"git_blob\": \"283d7297aa79bf48aafa4c21b3b178f491963c56\"\n  },\n  \"tests/test_linux_clocksource_cyc2ns_v1.py\": {\n    \"bytes\": 27543,\n    \"mode\": 420,\n    \"sha256\": \"5903ad759cebc5779eee29d791b295cec3b366c4c2b49075933693b18583b021\",\n    \"git_blob\": \"1a2b99a94760fa942e415792258f988a723835a7\"\n  },\n  \"tools/author_linux_clocksource_cyc2ns_v1.py\": {\n    \"bytes\": 19766,\n    \"mode\": 420,\n    \"sha256\": \"d7533a149f8b116c2a5ad5242c13557c2c4fedcc52c8a64e99e5f4c382f647c4\",\n    \"git_blob\": \"b97fa4f9c8b64f8576873ed9db19149e17f481ba\"\n  }\n}",
    "new": "{\n  \"compatibility/hia-link-disjoint-toolchain-lock.json\": {\n    \"bytes\": 4436,\n    \"mode\": 420,\n    \"sha256\": \"c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04\",\n    \"git_blob\": \"a4b8a2a59ba99c11187cd93c8b0ca402088cd28f\"\n  },\n  \"compatibility/native-linux-jiffies64-v1-abi.json\": {\n    \"bytes\": 8537,\n    \"mode\": 420,\n    \"sha256\": \"9ac3d9eb75358a5a9ef97c400f912e1d57f0953d23a1ee7611fdb927f08efe0c\",\n    \"git_blob\": \"e74305e0da57fde8f6985e6f80996251d2d85c68\"\n  },\n  \"compatibility/native-linux-ktime-order-v1-abi.json\": {\n    \"bytes\": 5078,\n    \"mode\": 420,\n    \"sha256\": \"3be4b1315f3acdcd9bb9d19f2fff206c11e576c1dc1d7ce5cce03dc9d36186e8\",\n    \"git_blob\": \"327b01bd195d4e446e854519caeed5394ee3a0f4\"\n  },\n  \"compatibility/native-linux-ktime-order-v1-linux-source-lock.json\": {\n    \"bytes\": 4592,\n    \"mode\": 420,\n    \"sha256\": \"8c1bf201044020303973b890cff38c7f49ffc225c4152da9a6c9a4ee0f8ef1d1\",\n    \"git_blob\": \"d458c19067be5885d77e7ead58beae2fdc7f4793\"\n  },\n  \"docs/native-linux-ktime-order-v1.md\": {\n    \"bytes\": 7119,\n    \"mode\": 420,\n    \"sha256\": \"0e2c861b8007c0a7d942eb07166673cfa72c974ee256716809fb4d56d573c536\",\n    \"git_blob\": \"dc5923f9112cf11d1db98c829ea50e52bca86bb2\"\n  },\n  \"src/linux_ktime_order_v1.hepta\": {\n    \"bytes\": 1589,\n    \"mode\": 420,\n    \"sha256\": \"dd79981d3932688d9b459a699bbdd5470b4e36e4c980f0a947d972c5a113e5ce\",\n    \"git_blob\": \"75c9d406932ce08f9b860eca087eb98d181d1707\"\n  },\n  \"src/linux_time64_values_v1.hepta\": {\n    \"bytes\": 19589,\n    \"mode\": 420,\n    \"sha256\": \"5c774fd235bb253655835e7237235f3e8dc3f885b59708d52edfcb4fd84982f1\",\n    \"git_blob\": \"e47232fcc904c97aa5c8feffaf68f7e855a2cfc0\"\n  },\n  \"tests/linux_ktime_order_v1_cases.py\": {\n    \"bytes\": 3254,\n    \"mode\": 420,\n    \"sha256\": \"3f22a68985981a8606910db617af8e4bd2156f62cd72d5315ea51f1a0dc8425c\",\n    \"git_blob\": \"0e111c071d65ee6df8a0d1e4b19fc0ea2ba42374\"\n  },\n  \"tests/linux_ktime_order_v1_reference.py\": {\n    \"bytes\": 1701,\n    \"mode\": 420,\n    \"sha256\": \"89a0cfbb296b85d14cd462cd147e55fbc3a2729e2081aaa1f64d95101edebf95\",\n    \"git_blob\": \"cca16992976d79fc277cb335b28f927390863e7b\"\n  },\n  \"tests/linux_ktime_order_v1_text.py\": {\n    \"bytes\": 10415,\n    \"mode\": 420,\n    \"sha256\": \"7a2493c084239f2efbee2ddce5a204fa4008d2bed76b7e30310a1ea0591f8403\",\n    \"git_blob\": \"b3a2966ff488aa31e6b71286f534ff658a8d62ee\"\n  },\n  \"tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h\": {\n    \"bytes\": 863,\n    \"mode\": 420,\n    \"sha256\": \"6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a\",\n    \"git_blob\": \"a248545f1e18ca3919a3971fa2df23ec09194807\"\n  },\n  \"tests/linux_reference/ktime_units_locked/include/linux/ktime.h\": {\n    \"bytes\": 5542,\n    \"mode\": 420,\n    \"sha256\": \"760577ab19ee8552aeb822ae1a1114b0caa3b5e6e821063eb52b1fc4f2d6816a\",\n    \"git_blob\": \"f247e564602fcc0614d8f1cf08e340dfa280c381\"\n  },\n  \"tests/linux_reference/ktime_units_locked/include/linux/types.h\": {\n    \"bytes\": 7039,\n    \"mode\": 420,\n    \"sha256\": \"d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6\",\n    \"git_blob\": \"53e0adca4b9fb516e5b7bbcaadeced855fa567b2\"\n  },\n  \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h\": {\n    \"bytes\": 879,\n    \"mode\": 420,\n    \"sha256\": \"faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc\",\n    \"git_blob\": \"1ed06964257c384b9a8cb0df90a650d043f8f232\"\n  },\n  \"tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h\": {\n    \"bytes\": 2035,\n    \"mode\": 420,\n    \"sha256\": \"f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd\",\n    \"git_blob\": \"48b933938877d95d6c2a412ed2d7b2e62ace2797\"\n  },\n  \"tests/test_linux_ktime_order_v1_models.py\": {\n    \"bytes\": 16800,\n    \"mode\": 420,\n    \"sha256\": \"4a871fe6ba01fbe26a8bd06b45a749cd90884c369f3d3fd1e192cfafa54b8828\",\n    \"git_blob\": \"3a67c6fb2875b6b08a6dd8ef9ebbec339f519068\"\n  },\n  \"tools/author_linux_ktime_order_v1.py\": {\n    \"bytes\": 16489,\n    \"mode\": 420,\n    \"sha256\": \"89fa315d31c89f45d4fc424558464c38c292423afc943cc5c6c35b4ca6b3c7a4\",\n    \"git_blob\": \"fb1bd8dc157ab1cdc1145e2fa9775ed735787060\"\n  },\n  \"compatibility/native-linux-ktime-set-v1-abi.json\": {\n    \"bytes\": 1981,\n    \"mode\": 420,\n    \"sha256\": \"30c4f7be43bd93604a59b25cb3bde00af7680b60d40f56a7e75e465bdf44ec96\",\n    \"git_blob\": \"e8d424ab770064e6b2fc53418294469375e52a68\"\n  },\n  \"compatibility/native-linux-ktime-set-v1-linux-source-lock.json\": {\n    \"bytes\": 8685,\n    \"mode\": 420,\n    \"sha256\": \"f136a71f9b7150170832ac7f6d318cb6a343b031d6c4b4953f4e04a4d6073b2c\",\n    \"git_blob\": \"1fcea1a714d3d8570c1072dd96b2dc4f5d9263c1\"\n  },\n  \"docs/native-linux-ktime-set-v1.md\": {\n    \"bytes\": 2849,\n    \"mode\": 420,\n    \"sha256\": \"daccfe54f68e861fab294a7e21d8f08cd5cb374dd2c4cfaa6715038c63d669d8\",\n    \"git_blob\": \"d79527697f3b5fed085db890309e7ab4bca096d8\"\n  },\n  \"src/linux_ktime_set_v1.hepta\": {\n    \"bytes\": 783,\n    \"mode\": 420,\n    \"sha256\": \"a92c713d265e1d10cfbbf9a3f99e00b7bbbf2eb1aeb21984836c44acfd825d2e\",\n    \"git_blob\": \"7a8d29052afeaf15b689fadb4c88492e9b14e909\"\n  },\n  \"tests/fixtures/linux_ktime_units_v1/generate_hia_selfhost.py.txt\": {\n    \"bytes\": 86483,\n    \"mode\": 420,\n    \"sha256\": \"3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0\",\n    \"git_blob\": \"5a509c2592420c6fcb869be2dc41da2e1630a419\"\n  },\n  \"tests/fixtures/linux_ktime_units_v1/hia_selfhost_signed.py.txt\": {\n    \"bytes\": 3642,\n    \"mode\": 420,\n    \"sha256\": \"eb3140aed200e975f613b68b9e4d386dd3a8343596439dfa747646e93c40b555\",\n    \"git_blob\": \"d831a704c6e21eb9d2bcf145d18a229c53916b5d\"\n  },\n  \"tests/linux_ktime_set_v1_cases.py\": {\n    \"bytes\": 1888,\n    \"mode\": 420,\n    \"sha256\": \"b3d27e169eba64f328a7317614bd8a65ca5e1639d154dda2eac54dfc02ede39d\",\n    \"git_blob\": \"18ecc46f1d93d895ba77cd945788a4ecfbabb136\"\n  },\n  \"tests/linux_ktime_set_v1_reference.py\": {\n    \"bytes\": 958,\n    \"mode\": 420,\n    \"sha256\": \"7ce0a5bc12e841a68cb168744ef74a6059175f70b9e9908f393ee38402bb654c\",\n    \"git_blob\": \"e4f0e46cf1c2e41f0fa3373c2307d1f578e851a3\"\n  },\n  \"tests/linux_ktime_set_v1_text.py\": {\n    \"bytes\": 10458,\n    \"mode\": 420,\n    \"sha256\": \"90ade3e48d5f3775c3b70b398daf9fad7fa62d6c93f88ac5fbf1c716bd0ddc95\",\n    \"git_blob\": \"2a907e45adbe54dc8f18d6edd48cb3c3694c739c\"\n  },\n  \"tests/linux_reference/ktime_delta_locked/Documentation/atomic_t.txt\": {\n    \"bytes\": 10220,\n    \"mode\": 420,\n    \"sha256\": \"717673f723f57ea07ca03d919e2a21e8fc2ce8c8808d3a1c6a9c36ae79885fe0\",\n    \"git_blob\": \"bee3b1bca9a7b46bcf9911f036c3280e77b4405a\"\n  },\n  \"tests/linux_reference/ktime_delta_locked/Makefile\": {\n    \"bytes\": 81061,\n    \"mode\": 420,\n    \"sha256\": \"a22fc6cb004a4379d2675514a9b90d3a13798d1d9284690ca80253b54c4a8d77\",\n    \"git_blob\": \"05c5b682ad50889915dcd3dd242e9eb00ae5d4a8\"\n  },\n  \"tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h\": {\n    \"bytes\": 321,\n    \"mode\": 420,\n    \"sha256\": \"8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43\",\n    \"git_blob\": \"5d72c84588388793d0d54a21b8252c48af3347d6\"\n  },\n  \"tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h\": {\n    \"bytes\": 1466,\n    \"mode\": 420,\n    \"sha256\": \"58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b\",\n    \"git_blob\": \"90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0\"\n  },\n  \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h\": {\n    \"bytes\": 1107,\n    \"mode\": 420,\n    \"sha256\": \"fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6\",\n    \"git_blob\": \"fadb3f857f2855db40dca88333d977e6a51b4c11\"\n  },\n  \"tests/linux_reference/ktime_units_locked/include/vdso/time64.h\": {\n    \"bytes\": 426,\n    \"mode\": 420,\n    \"sha256\": \"7bea2fb74771207f25d0d7659867388c65b74479e0aa7903c4ad0c7e8fac5834\",\n    \"git_blob\": \"b40cfa2aa33c8dea1aa431cdf7af97ab45b7f9fb\"\n  },\n  \"tests/linux_reference/time64_locked/include/linux/time64.h\": {\n    \"bytes\": 4793,\n    \"mode\": 420,\n    \"sha256\": \"4cc08243de589f85df68411aa998af561e77fb7c3ed024dfc2ed7738606ce1b1\",\n    \"git_blob\": \"9934331c7b86b7fb981c7aec0494ac2f5e72977e\"\n  },\n  \"tests/test_linux_ktime_set_v1.py\": {\n    \"bytes\": 15711,\n    \"mode\": 420,\n    \"sha256\": \"418b0aea1cce30ea2ef613da7ef487c2fc0aaf4787fede804b17612c2f143fc7\",\n    \"git_blob\": \"2bee0808394e004c25486ea62ac59f9a2cf6a162\"\n  },\n  \"tools/author_linux_ktime_set_v1.py\": {\n    \"bytes\": 17333,\n    \"mode\": 420,\n    \"sha256\": \"1129dc062be42f3db083ddd5c8d9fd437a3a5d765e663e3c3bf939f9b6dcd03f\",\n    \"git_blob\": \"a85546e2cf12bb09ae96f5358ccdece414d94fb8\"\n  },\n  \"compatibility/native-linux-ktime-add-safe-v1-abi.json\": {\n    \"bytes\": 1823,\n    \"mode\": 420,\n    \"sha256\": \"dd42312729fb78557c8a03dc646c9039bf31c04c1c2d902770e3021701342110\",\n    \"git_blob\": \"fd382934400a01c92e82bd1309508b84a5634396\"\n  },\n  \"compatibility/native-linux-ktime-add-safe-v1-linux-source-lock.json\": {\n    \"bytes\": 8256,\n    \"mode\": 420,\n    \"sha256\": \"4ef6fe7ba245cd8ab38f1f6eae49462c89478005ca697e0181f518f0dbe10097\",\n    \"git_blob\": \"df82d3a449b766c06291ef2b9ec5e224c851d4ec\"\n  },\n  \"docs/native-linux-ktime-add-safe-v1.md\": {\n    \"bytes\": 6259,\n    \"mode\": 420,\n    \"sha256\": \"c8314cc64125ede64a8f8051c28382460c5cbe4ef6f2d71bff08d1483574df02\",\n    \"git_blob\": \"7fc095084ae6fba563aac9f1a663545a5151356b\"\n  },\n  \"src/linux_ktime_add_safe_v1.hepta\": {\n    \"bytes\": 1188,\n    \"mode\": 420,\n    \"sha256\": \"e00c810fb366814c6f401cfbaece8d8b17390704a6defe66f98b6244e27650d0\",\n    \"git_blob\": \"4e53a2202828dd3503eb8a18dbed42c368c47b97\"\n  },\n  \"tests/linux_ktime_add_safe_v1_cases.py\": {\n    \"bytes\": 1776,\n    \"mode\": 420,\n    \"sha256\": \"f8fa680b81783265c6c3b62b84f84949c73734d0b916d798fca6c727304ddbfe\",\n    \"git_blob\": \"4dfc94c5747061dc3f2d9005372f56a77128d77d\"\n  },\n  \"tests/linux_ktime_add_safe_v1_reference.py\": {\n    \"bytes\": 899,\n    \"mode\": 420,\n    \"sha256\": \"a169726d4f9b5193bab5d968fb0cf05a9cc56f488128007e9755b0e13d8d6494\",\n    \"git_blob\": \"2fb4906dff979ba8cebe16ced915663837af124b\"\n  },\n  \"tests/linux_ktime_add_safe_v1_text.py\": {\n    \"bytes\": 10319,\n    \"mode\": 420,\n    \"sha256\": \"696abcbfc48dff698244c8d74a119d442d057020473326d019149cbbe81f9c0d\",\n    \"git_blob\": \"946c2b7b371eeb6470b4ac9e96a7c67602f87718\"\n  },\n  \"tests/linux_reference/ktime_add_safe_locked/kernel/time/hrtimer.c\": {\n    \"bytes\": 79019,\n    \"mode\": 420,\n    \"sha256\": \"c0d90e9ca887aade1f4173b8a1ba0f24464bcc458cc18472bd6652bd60c93991\",\n    \"git_blob\": \"cbf1693c86b3873f6ac5ed04bae7edccee485f88\"\n  },\n  \"tests/test_linux_ktime_add_safe_v1.py\": {\n    \"bytes\": 16283,\n    \"mode\": 420,\n    \"sha256\": \"3293db2044729044df17309296d6e312e7ca35c1d31ce70cd4a2beab703d0709\",\n    \"git_blob\": \"a100cbaa630b8983688491def3785d2188cb734f\"\n  },\n  \"tools/author_linux_ktime_add_safe_v1.py\": {\n    \"bytes\": 17133,\n    \"mode\": 420,\n    \"sha256\": \"ce3c8fb2010e54c6d79f45c109e1c0ae6ed04b9a4fd5d9691f03d7251e1d90b2\",\n    \"git_blob\": \"b357d7a79a4e66dff6cf2718a0490c4df2909e8d\"\n  },\n  \"compatibility/native-linux-ktime-delta-v1-abi.json\": {\n    \"bytes\": 7113,\n    \"mode\": 420,\n    \"sha256\": \"1fe140a81a2c792ef9b89daf91f0fb73bbfa3dd7966c5524817356c99667b6eb\",\n    \"git_blob\": \"b39dca8faf6a7acbc44ae188673929118eaf7a05\"\n  },\n  \"compatibility/native-linux-ktime-delta-v1-linux-source-lock.json\": {\n    \"bytes\": 6780,\n    \"mode\": 420,\n    \"sha256\": \"0f8391ab88c0e3d9c388f5784ad4835af556634b1946c684bc95b67df7068ad3\",\n    \"git_blob\": \"1ba54abcc85a8e65393874f027d2ff1754bfb0b1\"\n  },\n  \"compatibility/native-linux-ktime-units-v1-abi.json\": {\n    \"bytes\": 5845,\n    \"mode\": 420,\n    \"sha256\": \"98865ba52eb5dabfde8b2ec0251a0907b95cab3760ffffec03caeb8262e3c312\",\n    \"git_blob\": \"cb580b9b44493a3af2bf58a7c5441c7169070ab3\"\n  },\n  \"docs/native-linux-ktime-delta-v1.md\": {\n    \"bytes\": 7844,\n    \"mode\": 420,\n    \"sha256\": \"870a42c210c76f267ecc9e97170b651ac9481349eed893ca5b44bc6622e84421\",\n    \"git_blob\": \"a4a91aa5a8ff02ca1bb756c5a72a84c334c3fe24\"\n  },\n  \"src/linux_ktime_delta_v1.hepta\": {\n    \"bytes\": 5776,\n    \"mode\": 420,\n    \"sha256\": \"0d1cb950649d913f66f0aecfdb9a20c143842ea7ae7010e42ab4f8c25fc8ce2e\",\n    \"git_blob\": \"768d887f966b3dae1214a7a60f8858dee6251fa5\"\n  },\n  \"src/linux_ktime_units_v1.hepta\": {\n    \"bytes\": 5278,\n    \"mode\": 420,\n    \"sha256\": \"79a65870741481189201a10d1cf5eac1d43d267ff88f1868353e16831648f36d\",\n    \"git_blob\": \"6596b3f8b21e83a563569c7aa0aee4a995cccbdd\"\n  },\n  \"tests/fixtures/linux_ktime_delta_v1/generate_hia_selfhost.py.txt\": {\n    \"bytes\": 86483,\n    \"mode\": 420,\n    \"sha256\": \"3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0\",\n    \"git_blob\": \"5a509c2592420c6fcb869be2dc41da2e1630a419\"\n  },\n  \"tests/fixtures/linux_ktime_delta_v1/hia_selfhost_signed.py.txt\": {\n    \"bytes\": 3642,\n    \"mode\": 420,\n    \"sha256\": \"eb3140aed200e975f613b68b9e4d386dd3a8343596439dfa747646e93c40b555\",\n    \"git_blob\": \"d831a704c6e21eb9d2bcf145d18a229c53916b5d\"\n  },\n  \"tests/fixtures/linux_ktime_delta_v1/units_interpreter.py.txt\": {\n    \"bytes\": 12525,\n    \"mode\": 420,\n    \"sha256\": \"ebeb0a0ce499d858d5c704e6bd4bd98a19ecb8d39e8d852a02ff292284a6b1e8\",\n    \"git_blob\": \"2ad646632fb785ad0b105103596a2380d41f731d\"\n  },\n  \"tests/linux_ktime_delta_v1_cases.py\": {\n    \"bytes\": 4413,\n    \"mode\": 420,\n    \"sha256\": \"4393f3a311ad8636ec5ac26721eae6d424a59f20cad3569182d942c795387e68\",\n    \"git_blob\": \"4c7289de026ebef8925742426fb70cf6985dae50\"\n  },\n  \"tests/linux_ktime_delta_v1_interpreter.py\": {\n    \"bytes\": 12586,\n    \"mode\": 420,\n    \"sha256\": \"f4054514b03f75e3c4f22bf7fe4af408c497e71b3ab7456c469520efa9a46b70\",\n    \"git_blob\": \"188b17d901bb1f500d3da285d8ce9e8b28b9d9c4\"\n  },\n  \"tests/linux_ktime_delta_v1_reference.py\": {\n    \"bytes\": 2471,\n    \"mode\": 420,\n    \"sha256\": \"625bf0567ac65fc93a25070fda19bc772a9693e519561c185ce547381d399327\",\n    \"git_blob\": \"4f64f17e8735e67b4b186a68d943412add5742f7\"\n  },\n  \"tests/linux_reference/ktime_delta_locked/Documentation/core-api/wrappers/atomic_t.rst\": {\n    \"bytes\": 321,\n    \"mode\": 420,\n    \"sha256\": \"80a32b6b052d30b3ae87b500275e2f5b8b3243ee5e91cea9ad5909b21bdd7b10\",\n    \"git_blob\": \"ed109a964c778914d0b1641d201f65cb6e94ea8c\"\n  },\n  \"tests/linux_reference/ktime_delta_locked/arch/x86/include/uapi/asm/bitsperlong.h\": {\n    \"bytes\": 321,\n    \"mode\": 420,\n    \"sha256\": \"8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43\",\n    \"git_blob\": \"5d72c84588388793d0d54a21b8252c48af3347d6\"\n  },\n  \"tests/linux_reference/ktime_delta_locked/include/asm-generic/bitsperlong.h\": {\n    \"bytes\": 1466,\n    \"mode\": 420,\n    \"sha256\": \"58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b\",\n    \"git_blob\": \"90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0\"\n  },\n  \"tests/linux_reference/ktime_delta_locked/include/asm-generic/int-ll64.h\": {\n    \"bytes\": 863,\n    \"mode\": 420,\n    \"sha256\": \"6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a\",\n    \"git_blob\": \"a248545f1e18ca3919a3971fa2df23ec09194807\"\n  },\n  \"tests/linux_reference/ktime_delta_locked/include/linux/ktime.h\": {\n    \"bytes\": 5542,\n    \"mode\": 420,\n    \"sha256\": \"760577ab19ee8552aeb822ae1a1114b0caa3b5e6e821063eb52b1fc4f2d6816a\",\n    \"git_blob\": \"f247e564602fcc0614d8f1cf08e340dfa280c381\"\n  },\n  \"tests/linux_reference/ktime_delta_locked/include/linux/types.h\": {\n    \"bytes\": 7039,\n    \"mode\": 420,\n    \"sha256\": \"d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6\",\n    \"git_blob\": \"53e0adca4b9fb516e5b7bbcaadeced855fa567b2\"\n  },\n  \"tests/linux_reference/ktime_delta_locked/include/uapi/asm-generic/bitsperlong.h\": {\n    \"bytes\": 1107,\n    \"mode\": 420,\n    \"sha256\": \"fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6\",\n    \"git_blob\": \"fadb3f857f2855db40dca88333d977e6a51b4c11\"\n  },\n  \"tests/linux_reference/ktime_delta_locked/include/uapi/asm-generic/int-ll64.h\": {\n    \"bytes\": 879,\n    \"mode\": 420,\n    \"sha256\": \"faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc\",\n    \"git_blob\": \"1ed06964257c384b9a8cb0df90a650d043f8f232\"\n  },\n  \"tests/linux_reference/ktime_delta_locked/include/uapi/linux/types.h\": {\n    \"bytes\": 2035,\n    \"mode\": 420,\n    \"sha256\": \"f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd\",\n    \"git_blob\": \"48b933938877d95d6c2a412ed2d7b2e62ace2797\"\n  },\n  \"tests/linux_reference/ktime_delta_locked/include/vdso/time64.h\": {\n    \"bytes\": 426,\n    \"mode\": 420,\n    \"sha256\": \"7bea2fb74771207f25d0d7659867388c65b74479e0aa7903c4ad0c7e8fac5834\",\n    \"git_blob\": \"b40cfa2aa33c8dea1aa431cdf7af97ab45b7f9fb\"\n  },\n  \"tests/test_author_linux_ktime_delta_v1.py\": {\n    \"bytes\": 11257,\n    \"mode\": 420,\n    \"sha256\": \"946cf67e9e75be732dd5445007dc66a74569f58e64d28ac591252f820514dea7\",\n    \"git_blob\": \"83e5ce5724208c5133cf64613c26c3668d8ec421\"\n  },\n  \"tests/test_linux_ktime_delta_v1_models.py\": {\n    \"bytes\": 13936,\n    \"mode\": 420,\n    \"sha256\": \"79bd23bef1f07b5435524c4ffb76a802ee4019de70f3225fc70b08b36a37f1ae\",\n    \"git_blob\": \"81bc3b183beb4f9415204b99de3c12d4aabde9a6\"\n  },\n  \"tools/author_linux_ktime_delta_v1.py\": {\n    \"bytes\": 21993,\n    \"mode\": 420,\n    \"sha256\": \"bf6fe9c7bf76ad218166429bbb2e3915eea8c4640c644b4d1e3bfc743ac8fd61\",\n    \"git_blob\": \"bb1bdf010bfb6262e264d1151ebc51114c3262a7\"\n  },\n  \"compatibility/native-linux-clocksource-delta-v1-abi.json\": {\n    \"bytes\": 1958,\n    \"mode\": 420,\n    \"sha256\": \"84573af68ef30e0cec5a2a32e6cdbe562c8560554c152f68ebcb00a877922ac1\",\n    \"git_blob\": \"b5236dfdd598d39976c6779da83df2c9500edcc8\"\n  },\n  \"compatibility/native-linux-clocksource-delta-v1-linux-source-lock.json\": {\n    \"bytes\": 5296,\n    \"mode\": 420,\n    \"sha256\": \"9b750b830970bef7435ca2bbbf8b08d0bf157339e5fec87031f22692622fde33\",\n    \"git_blob\": \"c9601754106462255eb62f87aa3526e45b4e1ca5\"\n  },\n  \"docs/native-linux-clocksource-delta-v1.md\": {\n    \"bytes\": 2644,\n    \"mode\": 420,\n    \"sha256\": \"9b08bfa83aa6d833e689dfdd78541902d5d76051cbfdfbf09018e4b21bda1fdf\",\n    \"git_blob\": \"e7299be4a364b72cb98db32b6665d7a237ee6732\"\n  },\n  \"src/linux_clocksource_delta_v1.hepta\": {\n    \"bytes\": 546,\n    \"mode\": 420,\n    \"sha256\": \"7ecf689a3ca07103c61ffcf28ec084d24f23cf8e78c908f5a279c04f64c2b83f\",\n    \"git_blob\": \"8d8d4ee7d3db4efe763b5f53ae9567dbccfdb3e7\"\n  },\n  \"tests/linux_clocksource_delta_v1_cases.py\": {\n    \"bytes\": 1864,\n    \"mode\": 420,\n    \"sha256\": \"32ce5a75e11dd10e60faaf203bcb97f9c263ecf9b9c22c11eccc80426f811f74\",\n    \"git_blob\": \"2cbe7b5c86b66044911662cb73d16446f5126470\"\n  },\n  \"tests/linux_clocksource_delta_v1_reference.py\": {\n    \"bytes\": 1122,\n    \"mode\": 420,\n    \"sha256\": \"eab108bd4b6373f16a4d92ddadf8a500faeacd3162cffd252bab83b55e73a07b\",\n    \"git_blob\": \"d20a66b077da20b0ca88f1848b89494cf1679cb1\"\n  },\n  \"tests/linux_clocksource_delta_v1_text.py\": {\n    \"bytes\": 10576,\n    \"mode\": 420,\n    \"sha256\": \"f220c5fa5038b0608c516ea14549bebf284ffcc69775be6c7fdcb13835a8266e\",\n    \"git_blob\": \"898281b8e0fa1b658c305a270a4d57895ebd4b12\"\n  },\n  \"tests/linux_reference/clocksource_delta_locked/kernel/time/timekeeping_internal.h\": {\n    \"bytes\": 1579,\n    \"mode\": 420,\n    \"sha256\": \"191768f481fb5bbf1ca6e146332e8fdd80df3a0fa0d7185b8f370d4b23b50b83\",\n    \"git_blob\": \"6d719b8e5ea2d5516948ddb1ac3bba291b50b8ba\"\n  },\n  \"tests/test_linux_clocksource_delta_v1.py\": {\n    \"bytes\": 14819,\n    \"mode\": 420,\n    \"sha256\": \"da53dc5f953b7675456ceed495362dd7184ee49007aff0b98b1e10152ebcbbe8\",\n    \"git_blob\": \"6366bc3b5b280bf5e2ceecf72bb97b033250a7ca\"\n  },\n  \"tools/author_linux_clocksource_delta_v1.py\": {\n    \"bytes\": 14136,\n    \"mode\": 420,\n    \"sha256\": \"570ac1de2b491bd34b5c244a935237ad1eb1a095f2b0dbf889e7d2e823cb478e\",\n    \"git_blob\": \"17eb8b57517789bab0993a4ead7550fa499fde48\"\n  },\n  \"compatibility/native-linux-clocksource-cyc2ns-v1-abi.json\": {\n    \"bytes\": 2973,\n    \"mode\": 420,\n    \"sha256\": \"bed9b165a1c7ca5e3105d56f7239d6a3ddb829426d9e7e2d09b589cdce4a4150\",\n    \"git_blob\": \"bb6b38d8b9ecb3ebb8f195247ce8ba5a63d53500\"\n  },\n  \"compatibility/native-linux-clocksource-cyc2ns-v1-linux-source-lock.json\": {\n    \"bytes\": 5298,\n    \"mode\": 420,\n    \"sha256\": \"343a88812d559157e098a84ea0af85ebce3179e8f7f2ab6db3786bdce74cb14c\",\n    \"git_blob\": \"9de6dd9520106f10184076fedc438be8d8f197f5\"\n  },\n  \"docs/native-linux-clocksource-cyc2ns-v1.md\": {\n    \"bytes\": 7006,\n    \"mode\": 420,\n    \"sha256\": \"2c706f54639f1af80ccc184c8e31cf58e9e621b1b1cd6f1fe68873a164796bd7\",\n    \"git_blob\": \"553bdbd844eff25d49d9981e1c745eb745a3ea1e\"\n  },\n  \"src/linux_clocksource_cyc2ns_v1.hepta\": {\n    \"bytes\": 3211,\n    \"mode\": 420,\n    \"sha256\": \"9bf22d6e01e0fc6b70f6c8f1b9ef84989212a9b5bf7f1dcdcce7cd652bfdaec6\",\n    \"git_blob\": \"e750186f18bfbd4c9b5db7e8a6991291c17f4e3e\"\n  },\n  \"tests/linux_clocksource_cyc2ns_v1_cases.py\": {\n    \"bytes\": 2777,\n    \"mode\": 420,\n    \"sha256\": \"91b257542cd6a6571185f8399fb39f9c871837acee6b4a70146d98c7b5bad6b9\",\n    \"git_blob\": \"ac782f53bba52ea87aa9e17e00136189eead2cd7\"\n  },\n  \"tests/linux_clocksource_cyc2ns_v1_reference.py\": {\n    \"bytes\": 1494,\n    \"mode\": 420,\n    \"sha256\": \"c44ada1071d18ce5e3ef03c1dd4abb05eced3a742fda0ab2cbf3f432cd8aa531\",\n    \"git_blob\": \"2b2b75b8ad445206f80c24199ac2b85fd0a4c5c3\"\n  },\n  \"tests/linux_clocksource_cyc2ns_v1_text.py\": {\n    \"bytes\": 13476,\n    \"mode\": 420,\n    \"sha256\": \"11197b8afd8f6808f70814048968fc4f294ba4065e7e9ae6c8af6434395cc5c3\",\n    \"git_blob\": \"eb5c47d4fda3972517bf62c676fcf30f2bc0f705\"\n  },\n  \"tests/linux_reference/clocksource_cyc2ns_locked/include/linux/clocksource.h\": {\n    \"bytes\": 11900,\n    \"mode\": 420,\n    \"sha256\": \"1ee6bfd650f9a7daa0fd566336860a525338046eb9ffa46ebc5762dbf8ce4d97\",\n    \"git_blob\": \"283d7297aa79bf48aafa4c21b3b178f491963c56\"\n  },\n  \"tests/test_linux_clocksource_cyc2ns_v1.py\": {\n    \"bytes\": 27543,\n    \"mode\": 420,\n    \"sha256\": \"5903ad759cebc5779eee29d791b295cec3b366c4c2b49075933693b18583b021\",\n    \"git_blob\": \"1a2b99a94760fa942e415792258f988a723835a7\"\n  },\n  \"tools/author_linux_clocksource_cyc2ns_v1.py\": {\n    \"bytes\": 19766,\n    \"mode\": 420,\n    \"sha256\": \"d7533a149f8b116c2a5ad5242c13557c2c4fedcc52c8a64e99e5f4c382f647c4\",\n    \"git_blob\": \"b97fa4f9c8b64f8576873ed9db19149e17f481ba\"\n  },\n  \"compatibility/native-linux-clock-mult-shift-v1-abi.json\": {\n    \"bytes\": 3735,\n    \"git_blob\": \"d3f13e96524fe2085a94da579207de3e276de3c8\",\n    \"mode\": 420,\n    \"sha256\": \"6d9e86d5796ae04de47c6066a452d861921fe0c6a375cefbdc4e006fccf3375f\"\n  },\n  \"compatibility/native-linux-clock-mult-shift-v1-linux-source-lock.json\": {\n    \"bytes\": 7240,\n    \"git_blob\": \"8611377037a057108caf29df0a557b143463c379\",\n    \"mode\": 420,\n    \"sha256\": \"6440e87bd41007ebe63a8ff5ca97aa5af724d7899a36fb4931932be3ef25006e\"\n  },\n  \"docs/native-linux-clock-mult-shift-v1.md\": {\n    \"bytes\": 6741,\n    \"git_blob\": \"ebc3abdf5e9d68554b1bd1a3b788cabf9b7dd148\",\n    \"mode\": 420,\n    \"sha256\": \"ff52d0ee8c5a67f4459de0793fc000bb12a25b2f542a44122919cb56fa56fcb6\"\n  },\n  \"src/linux_clock_mult_shift_v1.hepta\": {\n    \"bytes\": 7477,\n    \"git_blob\": \"7e7b7566ef3f00537c5babc121589009bb2ca459\",\n    \"mode\": 420,\n    \"sha256\": \"89c205de952eff96722cbe0d596080c013a66def2e87b147e42d673a3eb690b8\"\n  },\n  \"tests/fixtures/linux_clock_mult_shift_v1/linux_ktime_units_v1.hepta.txt\": {\n    \"bytes\": 5278,\n    \"git_blob\": \"6596b3f8b21e83a563569c7aa0aee4a995cccbdd\",\n    \"mode\": 420,\n    \"sha256\": \"79a65870741481189201a10d1cf5eac1d43d267ff88f1868353e16831648f36d\"\n  },\n  \"tests/linux_clock_mult_shift_v1_cases.py\": {\n    \"bytes\": 1878,\n    \"git_blob\": \"f07e587a52ca8e573c9b0bb79b4b18833ef5aee2\",\n    \"mode\": 420,\n    \"sha256\": \"7ce0b434f180da6f319f88517af09f472d1873e4609d9706a1a6bf36b0f68d24\"\n  },\n  \"tests/linux_clock_mult_shift_v1_reference.py\": {\n    \"bytes\": 1554,\n    \"git_blob\": \"8a07c814c2b8bc602c8b06dece66e48fa24ee806\",\n    \"mode\": 420,\n    \"sha256\": \"f5e2388c0ae41db17e69033e6fd705c6f490f634b34cf43fa0d537a03a18329a\"\n  },\n  \"tests/linux_clock_mult_shift_v1_text.py\": {\n    \"bytes\": 17917,\n    \"git_blob\": \"0c05b820fd9f5b4a9aed8d81be569991b8fc2c77\",\n    \"mode\": 420,\n    \"sha256\": \"f6e079e3c41110d25709fd6d1d42535827789bae8ff12d62aa7d8a258fec507b\"\n  },\n  \"tests/linux_reference/clock_mult_shift_locked/arch/x86/include/asm/div64.h\": {\n    \"bytes\": 3113,\n    \"git_blob\": \"8a2d343f977ec788f29104b1fa76c7f3b7576e47\",\n    \"mode\": 420,\n    \"sha256\": \"db53b75a92cb42107f5e7e98fabd6bff05a04720ad110755facaad5eac34a7fb\"\n  },\n  \"tests/linux_reference/clock_mult_shift_locked/include/asm-generic/div64.h\": {\n    \"bytes\": 6173,\n    \"git_blob\": \"25e7b4b58dcf55a395b9db72e01f2cd220da58a0\",\n    \"mode\": 420,\n    \"sha256\": \"288acb881f07893b78dde25bd9df2185db53442a38dc42de4ece20e34a7ccdb9\"\n  },\n  \"tests/linux_reference/clock_mult_shift_locked/kernel/time/clocksource.c\": {\n    \"bytes\": 44001,\n    \"git_blob\": \"58c0ca11cdc5a5923632c9ef10e0a9f7cf798fb5\",\n    \"mode\": 420,\n    \"sha256\": \"b5000d02b088d5e6c72a2059d81499daeed0bb488e26e4cbbd7f8364ed89a217\"\n  },\n  \"tests/test_author_linux_clock_mult_shift_v1.py\": {\n    \"bytes\": 9858,\n    \"git_blob\": \"4e8b15359ccbb4643f4d8f7e6c069ad8b1765841\",\n    \"mode\": 420,\n    \"sha256\": \"6e322e371fabf3d1b185b01ce050be042e65f413459854cd5b6c34cf0729acbf\"\n  },\n  \"tests/test_linux_clock_mult_shift_v1.py\": {\n    \"bytes\": 21380,\n    \"git_blob\": \"41e54537abf33462ce8ab936066d679c7df16274\",\n    \"mode\": 420,\n    \"sha256\": \"743be169f56b102a966e1af88c5b2729b0d8db406342c597727c3a532128b2df\"\n  },\n  \"tools/author_linux_clock_mult_shift_v1.py\": {\n    \"bytes\": 30736,\n    \"git_blob\": \"03ded138df7b9e9994a3d89b1d5ee49d969ab681\",\n    \"mode\": 420,\n    \"sha256\": \"0644d06ef2f344a66070607b7efd8392db83a1806c9baad0ae73aae8cacc534f\"\n  }\n}",
    "count": 1
  },
  {
    "old": "def run_controls(root, output, driver_before, component):\n",
    "new": "def mult_shift_evidence(namespaces, config, text_module):\n    \"\"\"Collect all original observation lists without replaying any operation.\"\"\"\n    model = namespaces.get(config[\"tests\"][-1][0], {})\n    author = namespaces.get(config[\"tests\"][0][0], {})\n    vectors = model.get(\"CORPUS_OBSERVATIONS\", [])\n    evidence = {\n        \"goldens\": model.get(\"GOLDEN_OBSERVATIONS\", []),\n        \"mutants\": model.get(\"MUTANT_OBSERVATIONS\", []),\n        \"divider\": model.get(\"DIVIDER_OBSERVATIONS\", []),\n        \"properties\": model.get(\"PROPERTY_OBSERVATIONS\", []),\n        \"parser\": model.get(\"PARSER_OBSERVATIONS\", []),\n        \"source_refusals\": author.get(\"SOURCE_REFUSALS\", []),\n        \"scope\": \"Original mult_shift source/model observations; no replay or new oracle\",\n    }\n    counters = {} if text_module is None else dict(text_module.COUNTERS)\n    return vectors, evidence, counters\n\n\ndef run_controls(root, output, driver_before, component):\n",
    "count": 1
  },
  {
    "old": "            interpreter_counters = dict(evidence[\"interpreter_stats\"])\n        else:\n",
    "new": "            interpreter_counters = dict(evidence[\"interpreter_stats\"])\n        elif config[\"evidence_kind\"] == \"mult_shift_globals\":\n            vectors, evidence, interpreter_counters = mult_shift_evidence(\n                namespaces, config, sys.modules.get(config[\"text_module\"]))\n        else:\n",
    "count": 1
  }
]''')
MULT_MAKE_EDITS = json.loads(r'''[
  {
    "old": ".PHONY: test-linux-time64-ktime_order-source test-linux-time64-ktime_set-source test-linux-time64-ktime_add_safe-source test-linux-time64-ktime_delta-source test-linux-time64-clocksource_delta-source test-linux-time64-clocksource_cyc2ns-source",
    "new": ".PHONY: test-linux-time64-ktime_order-source test-linux-time64-ktime_set-source test-linux-time64-ktime_add_safe-source test-linux-time64-ktime_delta-source test-linux-time64-clocksource_delta-source test-linux-time64-clocksource_cyc2ns-source test-linux-time64-clock_mult_shift-source",
    "count": 1
  },
  {
    "old": "build-linux-time64-native:\n",
    "new": "test-linux-time64-clock_mult_shift-source:\n\t$(call time64_alias_logged,clock-mult-shift-source,tools/run_linux_ktime_leaf_checks.py --component clock_mult_shift --output \"$(TIME64_NATIVE_WORK)/clock-mult-shift-source\")\n\nbuild-linux-time64-native:\n",
    "count": 1
  }
]''')
MULT_WORKFLOW_EDITS = json.loads(r'''[
  {
    "old": "      - 'tests/fixtures/linux_clocksource_cyc2ns_native_integration/**'\n",
    "new": "      - 'tests/fixtures/linux_clocksource_cyc2ns_native_integration/**'\n      - 'src/linux_clock_mult_shift*'\n      - 'compatibility/*clock-mult-shift*'\n      - 'tests/*clock_mult_shift*'\n      - 'tools/*clock_mult_shift*'\n      - 'docs/*clock-mult-shift*'\n      - 'tests/linux_reference/clock_mult_shift_locked/**'\n      - 'tests/fixtures/linux_clock_mult_shift_v1/**'\n      - 'tests/fixtures/linux_clock_mult_shift_native_integration/**'\n",
    "count": 2
  },
  {
    "old": ", clocksource_delta, clocksource_cyc2ns]",
    "new": ", clocksource_delta, clocksource_cyc2ns, clock_mult_shift]",
    "count": 1
  }
]''')
MULT_PRIOR_METHOD_EDITS = json.loads(r'''[
  {
    "old": "    def test_actual_cyc_six_branch_launcher_has_complete_inverse(self):\n        current = (ROOT / CYC_LAUNCHER).read_text()\n",
    "new": "    def test_actual_cyc_six_branch_launcher_has_complete_inverse(self):\n        current = restore_mult_if_current((ROOT / CYC_LAUNCHER).read_text())\n"
  },
  {
    "old": "    def test_actual_cyc_make_workflow_have_complete_inverse_and_trigger_coverage(self):\n        make = (ROOT / \"tools/linux_time64_native.mk\").read_text()\n        workflow = (ROOT / \".github/workflows/native-linux-time64-values-v1.yml\").read_text()\n",
    "new": "    def test_actual_cyc_make_workflow_have_complete_inverse_and_trigger_coverage(self):\n        make = restore_mult_if_current((ROOT / \"tools/linux_time64_native.mk\").read_text())\n        workflow = restore_mult_if_current((ROOT / \".github/workflows/native-linux-time64-values-v1.yml\").read_text())\n"
  }
]''')
MULT_SOURCE_PINS = json.loads(r'''{
  "compatibility/hia-link-disjoint-toolchain-lock.json": {
    "bytes": 4436,
    "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f",
    "mode": 420,
    "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04"
  },
  "compatibility/native-linux-clock-mult-shift-v1-abi.json": {
    "bytes": 3735,
    "git_blob": "d3f13e96524fe2085a94da579207de3e276de3c8",
    "mode": 420,
    "sha256": "6d9e86d5796ae04de47c6066a452d861921fe0c6a375cefbdc4e006fccf3375f"
  },
  "compatibility/native-linux-clock-mult-shift-v1-linux-source-lock.json": {
    "bytes": 7240,
    "git_blob": "8611377037a057108caf29df0a557b143463c379",
    "mode": 420,
    "sha256": "6440e87bd41007ebe63a8ff5ca97aa5af724d7899a36fb4931932be3ef25006e"
  },
  "compatibility/native-linux-clocksource-cyc2ns-v1-abi.json": {
    "bytes": 2973,
    "git_blob": "bb6b38d8b9ecb3ebb8f195247ce8ba5a63d53500",
    "mode": 420,
    "sha256": "bed9b165a1c7ca5e3105d56f7239d6a3ddb829426d9e7e2d09b589cdce4a4150"
  },
  "docs/native-linux-clock-mult-shift-v1.md": {
    "bytes": 6741,
    "git_blob": "ebc3abdf5e9d68554b1bd1a3b788cabf9b7dd148",
    "mode": 420,
    "sha256": "ff52d0ee8c5a67f4459de0793fc000bb12a25b2f542a44122919cb56fa56fcb6"
  },
  "src/linux_clock_mult_shift_v1.hepta": {
    "bytes": 7477,
    "git_blob": "7e7b7566ef3f00537c5babc121589009bb2ca459",
    "mode": 420,
    "sha256": "89c205de952eff96722cbe0d596080c013a66def2e87b147e42d673a3eb690b8"
  },
  "tests/fixtures/linux_clock_mult_shift_v1/linux_ktime_units_v1.hepta.txt": {
    "bytes": 5278,
    "git_blob": "6596b3f8b21e83a563569c7aa0aee4a995cccbdd",
    "mode": 420,
    "sha256": "79a65870741481189201a10d1cf5eac1d43d267ff88f1868353e16831648f36d"
  },
  "tests/linux_clock_mult_shift_v1_cases.py": {
    "bytes": 1878,
    "git_blob": "f07e587a52ca8e573c9b0bb79b4b18833ef5aee2",
    "mode": 420,
    "sha256": "7ce0b434f180da6f319f88517af09f472d1873e4609d9706a1a6bf36b0f68d24"
  },
  "tests/linux_clock_mult_shift_v1_reference.py": {
    "bytes": 1554,
    "git_blob": "8a07c814c2b8bc602c8b06dece66e48fa24ee806",
    "mode": 420,
    "sha256": "f5e2388c0ae41db17e69033e6fd705c6f490f634b34cf43fa0d537a03a18329a"
  },
  "tests/linux_clock_mult_shift_v1_text.py": {
    "bytes": 17917,
    "git_blob": "0c05b820fd9f5b4a9aed8d81be569991b8fc2c77",
    "mode": 420,
    "sha256": "f6e079e3c41110d25709fd6d1d42535827789bae8ff12d62aa7d8a258fec507b"
  },
  "tests/linux_reference/clock_mult_shift_locked/arch/x86/include/asm/div64.h": {
    "bytes": 3113,
    "git_blob": "8a2d343f977ec788f29104b1fa76c7f3b7576e47",
    "mode": 420,
    "sha256": "db53b75a92cb42107f5e7e98fabd6bff05a04720ad110755facaad5eac34a7fb"
  },
  "tests/linux_reference/clock_mult_shift_locked/include/asm-generic/div64.h": {
    "bytes": 6173,
    "git_blob": "25e7b4b58dcf55a395b9db72e01f2cd220da58a0",
    "mode": 420,
    "sha256": "288acb881f07893b78dde25bd9df2185db53442a38dc42de4ece20e34a7ccdb9"
  },
  "tests/linux_reference/clock_mult_shift_locked/kernel/time/clocksource.c": {
    "bytes": 44001,
    "git_blob": "58c0ca11cdc5a5923632c9ef10e0a9f7cf798fb5",
    "mode": 420,
    "sha256": "b5000d02b088d5e6c72a2059d81499daeed0bb488e26e4cbbd7f8364ed89a217"
  },
  "tests/linux_reference/clocksource_cyc2ns_locked/include/linux/clocksource.h": {
    "bytes": 11900,
    "git_blob": "283d7297aa79bf48aafa4c21b3b178f491963c56",
    "mode": 420,
    "sha256": "1ee6bfd650f9a7daa0fd566336860a525338046eb9ffa46ebc5762dbf8ce4d97"
  },
  "tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h": {
    "bytes": 321,
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "mode": 420,
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43"
  },
  "tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h": {
    "bytes": 1466,
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0",
    "mode": 420,
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b"
  },
  "tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h": {
    "bytes": 863,
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
    "mode": 420,
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a"
  },
  "tests/linux_reference/ktime_units_locked/include/linux/types.h": {
    "bytes": 7039,
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420,
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6"
  },
  "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h": {
    "bytes": 1107,
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
    "mode": 420,
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6"
  },
  "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h": {
    "bytes": 879,
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420,
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc"
  },
  "tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h": {
    "bytes": 2035,
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420,
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd"
  },
  "tests/test_author_linux_clock_mult_shift_v1.py": {
    "bytes": 9858,
    "git_blob": "4e8b15359ccbb4643f4d8f7e6c069ad8b1765841",
    "mode": 420,
    "sha256": "6e322e371fabf3d1b185b01ce050be042e65f413459854cd5b6c34cf0729acbf"
  },
  "tests/test_linux_clock_mult_shift_v1.py": {
    "bytes": 21380,
    "git_blob": "41e54537abf33462ce8ab936066d679c7df16274",
    "mode": 420,
    "sha256": "743be169f56b102a966e1af88c5b2729b0d8db406342c597727c3a532128b2df"
  },
  "tools/author_linux_clock_mult_shift_v1.py": {
    "bytes": 30736,
    "git_blob": "03ded138df7b9e9994a3d89b1d5ee49d969ab681",
    "mode": 420,
    "sha256": "0644d06ef2f344a66070607b7efd8392db83a1806c9baad0ae73aae8cacc534f"
  }
}''')
MULT_CURRENT_FILES = json.loads(r'''{
  "tests/linux_time64_native.py": {
    "bytes": 52853,
    "git_blob": "264d5a949a17af1871b7e170bdc6bec43ea4ed3f",
    "mode": 420,
    "sha256": "ab32a4f41a1607384bc49bb60e73b7b92a9602eafa53c2c38f539c56c469e138"
  },
  "tools/run_linux_ktime_leaf_checks.py": {
    "bytes": 89775,
    "git_blob": "07dfc489e3992ea0a267e1e7053fad1571e5eeec",
    "mode": 420,
    "sha256": "b693e7e6a06da3630dcddab2cfa8c50c5438263078959108e6732770c6e0a498"
  },
  "tools/linux_time64_native.mk": {
    "bytes": 13734,
    "git_blob": "35f18772c2283ff8fdc3bbeadc685c20d66cd659",
    "mode": 420,
    "sha256": "bf808c4c68cca9e892622004eae98fe4f84c3942e5c0aaa2e9f5d85f6df1e93b"
  },
  ".github/workflows/native-linux-time64-values-v1.yml": {
    "bytes": 15175,
    "git_blob": "21d7f50e885fbe9ce042a6f3db03633f5e2561b3",
    "mode": 420,
    "sha256": "778961b01e7baf3b2e418da95cba60f66646167846b1b92d1fc3950475a253c9"
  },
  "tests/linux_clock_mult_shift_native_cases.py": {
    "bytes": 6956,
    "sha256": "3843d52490f0180a1f576a221abcd1f39f24152292fa50f527f9302a9cdfb043",
    "git_blob": "e93e3fcb2ca76543e2b88dd9e76d29cf96123da8",
    "mode": 420
  },
  "tests/test_linux_clock_mult_shift_native_cases.py": {
    "bytes": 15759,
    "sha256": "366573c991e0e07298784ba1c46cf6f228b785021b870d58b686ca3da2e3eeef",
    "git_blob": "8c89dbb1cdfd10fdb1663d0450840920fb907dcb",
    "mode": 420
  },
  "docs/native-linux-clock-mult-shift-v1-integration.md": {
    "bytes": 7035,
    "sha256": "7437e81957ec831b6721f93ff43c08a0e54e0caba3ff561e145d71f34ae2b288",
    "git_blob": "56ae197dad2e9da6ed0775f909535c38ae403714",
    "mode": 420
  }
}''')
MULT_SYNTHETIC_EVIDENCE = {}

def restore_mult_text(source, edits, current_git, parent_git):
    """Prove the entire descendant-to-parent transformation, including all bytes."""
    actual = static.git_blob(source.encode())
    if actual == parent_git:
        return source
    assert actual == current_git
    restored = source
    for edit in reversed(edits):
        assert restored.count(edit["new"]) == edit.get("count", 1)
        restored = restored.replace(edit["new"], edit["old"])
    assert static.git_blob(restored.encode()) == parent_git
    return restored


def restore_mult_if_current(source):
    source = restore_limits_if_current(source)
    actual = static.git_blob(source.encode())
    for current, parent, edits in (
        (MULT_NATIVE_GIT, CYC_NATIVE_GIT, MULT_NATIVE_EDITS),
        (MULT_LAUNCHER_GIT, CYC_LAUNCHER_GIT, MULT_LAUNCHER_EDITS),
        (MULT_MAKE_GIT, CYC_MAKE_GIT, MULT_MAKE_EDITS),
        (MULT_WORKFLOW_GIT, CYC_WORKFLOW_GIT, MULT_WORKFLOW_EDITS),
    ):
        if actual == current:
            return restore_mult_text(source, edits, current, parent)
    return source


def mult_inputs():
    return sorted(set(cyc_inputs()) | {ROOT / name for name in MULT_SOURCE_PINS}
                  | {ROOT / name for name in MULT_CURRENT_FILES}
                  | {ROOT / MULT_CONTROL_PARENT, ROOT / MULT_LAUNCHER_PARENT})


def mult_snapshot():
    result = {}
    for path in mult_inputs():
        assert path.resolve() == path and path.is_file() and not path.is_symlink()
        raw = path.read_bytes()
        result[path.relative_to(ROOT).as_posix()] = {
            "bytes": len(raw), "sha256": static.sha(raw),
            "git_blob": static.git_blob(raw), "mode": stat.S_IMODE(path.stat().st_mode)}
    return result


def mult_prior_methods(source):
    wanted = {"StaticAdmissionControls", "ThreeLeafIntegrationControls",
              "ClocksourceIntegrationControls", "Cyc2nsIntegrationControls"}
    result = {}
    lines = source.splitlines(keepends=True)
    for node in ast.parse(source).body:
        if isinstance(node, ast.ClassDef) and node.name in wanted:
            for child in node.body:
                if isinstance(child, ast.FunctionDef) and child.name.startswith("test_"):
                    result[(node.name, child.name)] = "".join(lines[child.lineno - 1:child.end_lineno])
    assert len(result) == 78
    return result


def mult_data_branch(source, root, subject):
    """Execute only this named pure set insertion, never the production module."""
    whole = ast.parse(complete_block(source, "source_paths")).body[0]
    expected = ast.parse('if subject["name"] == "clock_mult_shift":\n'
                         '    paths.update(subject["cases"].author_data_paths(ROOT, component=subject["name"]))\n').body[0]
    matches = [node for node in whole.body
               if isinstance(node, ast.If) and ast.dump(node) == ast.dump(expected)]
    assert len(matches) == 1
    namespace = {"ROOT": root, "subject": subject, "paths": set()}
    exec(compile(ast.Module(body=matches, type_ignores=[]),
                 "exact-clock-mult-shift-data-insertion.pure-control", "exec"), namespace)
    return namespace["paths"]


def mult_model_journal(subject, functions, rows):
    path = OUTPUT / "mult-shift-synthetic-observations.jsonl"
    counts = {0: 0, (1 << 64) - 22: 0}
    records = spans = 0
    with path.open("x", encoding="utf-8") as stream:
        for alignment in functions["campaign_alignments"](subject):
            for case in rows:
                observation = cyc_observation(case, alignment, functions, subject)
                spans += functions["validate_observation"](case, alignment, observation, subject)
                counts[observation["result"]] += 1
                records += 1
                stream.write(json.dumps(observation, sort_keys=True) + "\n")
    assert records == 17424 and counts == {0: 16200, (1 << 64) - 22: 1224}
    assert spans == 1319208
    raw = path.read_bytes()
    result = {"path": str(path), "bytes": len(raw), "sha256": static.sha(raw),
              "git_blob": static.git_blob(raw), "mode": stat.S_IMODE(path.stat().st_mode),
              "rows": records, "complete_synthetic_root_span_bytes": spans,
              "successes": counts[0], "refusals": counts[(1 << 64) - 22],
              "scope": "Original independent wide integer/full-byte model and synthetic roots only; no native calls"}
    MULT_SYNTHETIC_EVIDENCE.update(result)
    return result


class MultShiftIntegrationControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.current = restore_limits_if_current((ROOT / "tests/linux_time64_native.py").read_text())
        assert static.git_blob(cls.current.encode()) == MULT_NATIVE_GIT
        cls.ancestor = restore_mult_text(cls.current, MULT_NATIVE_EDITS,
                                        MULT_NATIVE_GIT, CYC_NATIVE_GIT)
        cls.helper = (ROOT / "tests/linux_time64_native_static.py").read_bytes()
        assert static.git_blob(cls.helper) == THREE_STATIC_GIT
        cls.functions = pure_clock_functions(cls.current, ROOT)
        cls.subject = cls.functions["component"](MULT_COMPONENT)
        cls.rows = cls.functions["validate_cases"](cls.subject)

    def test_mult_complete_inverse_and_all_78_prior_methods(self):
        parent = (ROOT / MULT_CONTROL_PARENT).read_bytes()
        self.assertEqual(static.git_blob(parent), MULT_CONTROL_PARENT_GIT)
        current = Path(__file__).read_text()
        prior_methods = mult_prior_methods(parent.decode())
        current_methods = mult_prior_methods(current)
        self.assertEqual(set(prior_methods), set(current_methods))
        self.assertEqual(sum(prior_methods[key] == current_methods[key] for key in prior_methods), 76)
        for edit in reversed(MULT_PRIOR_METHOD_EDITS):
            self.assertEqual(current.count(edit["new"]), 1)
            current = current.replace(edit["new"], edit["old"], 1)
        self.assertEqual(mult_prior_methods(current), prior_methods)
        self.assertEqual(cyc_prior_methods(parent.decode()), cyc_prior_methods(Path(__file__).read_text()))
        self.assertEqual(static.git_blob(self.ancestor.encode()), CYC_NATIVE_GIT)
        restored = self.current
        for edit in reversed(MULT_NATIVE_EDITS):
            self.assertEqual(restored.count(edit["new"]), edit.get("count", 1))
            restored = restored.replace(edit["new"], edit["old"])
        self.assertEqual(restored, self.ancestor)
        for edit in MULT_NATIVE_EDITS:
            with self.assertRaises(AssertionError):
                restore_mult_text(self.current.replace(edit["new"], edit["new"] + " ", 1),
                                  MULT_NATIVE_EDITS, MULT_NATIVE_GIT, CYC_NATIVE_GIT)
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])

    def test_actual_mult_registry_and_all_fourteen_prior_alignment_policies(self):
        old = literal_assignment(self.ancestor, "COMPONENTS")
        corpora = literal_assignment(self.ancestor, "CORPUS_MODULES")
        self.assertEqual(len(old), 14)
        self.assertEqual(literal_assignment(self.current, "COMPONENTS"),
                         old | {MULT_COMPONENT: "linux_clock_mult_shift_v1"})
        self.assertEqual(literal_assignment(self.current, "CORPUS_MODULES"),
                         corpora | {MULT_COMPONENT: ("linux_clock_mult_shift_native_cases",
                                                    "linux_clock_mult_shift_v1_reference")})
        self.assertEqual(self.subject["cases"].__name__, "linux_clock_mult_shift_native_cases")
        self.assertEqual(self.subject["reference"].__name__, "linux_clock_mult_shift_v1_reference")
        self.assertEqual(tuple(self.subject["reference"].EXPORTS), (MULT_EXPORT,))
        old_functions = pure_clock_functions(self.ancestor, ROOT)
        for name in old:
            for codes in ([1], [1, 1, 1, 1, 1, 1], [6, 7], [1, 7], [1, 1, 1, 7]):
                sample = {"name": name, "exports": [{"parameter_codes": codes}]}
                self.assertEqual(self.functions["campaign_alignments"](sample),
                                 old_functions["campaign_alignments"](sample))
        unnamed = {"exports": [{"parameter_codes": [6, 7]}]}
        self.assertEqual(self.functions["campaign_alignments"](unnamed), (0, 1))
        self.assertEqual(self.functions["campaign_alignments"](self.subject), tuple(range(8)))
        self.assertEqual(literal_assignment(self.current, "ALIGNMENTS"), (0, 1))

    def test_actual_mult_exact_five_word_record_and_unchanged_u64_admission(self):
        contract = self.subject["contract"]
        records = [[MULT_EXPORT, 2, [1, 1, 1, 7], 1, 12, 5, 0, 1]]
        self.assertEqual(self.functions["expected_records"](self.subject), records)
        self.assertEqual(static.expected_records(contract), records)
        self.assertEqual(static.composition(contract), {
            "roles": ["time64"], "exports": [MULT_EXPORT], "objects": 1,
            "records": 1, "relocations": 0, "export_count": 1, "metadata_bytes": 352})
        self.assertEqual(contract["exports"][0]["parameters"],
                         ["raw_from:u64", "raw_to:u64", "raw_maxsec:u64", "output:mutbuf"])
        self.assertEqual(contract["output_fields"], [
            {"name": "mult", "offset": 0, "bytes": 4, "encoding": "little-endian u32"},
            {"name": "shift", "offset": 4, "bytes": 4, "encoding": "little-endian u32"}])
        variants = []
        for key, value in (("profile", "other"), ("imports", ["foreign"]),
                           ("import_count", 1), ("export_count", 2)):
            bad = copy.deepcopy(contract); bad[key] = value; variants.append(bad)
        for key, value in (("scalar_register_words", 6), ("metadata_contract", 0),
                           ("parameter_codes", [6, 6, 6, 7]), ("effect_mask", -1)):
            bad = copy.deepcopy(contract); bad["exports"][0][key] = value; variants.append(bad)
        bad = copy.deepcopy(contract)
        bad["exports"][0].update(result="bool", result_code=5, canonical_result_values=[0, 1])
        variants.append(bad)
        for index, bad in enumerate(variants):
            with self.subTest(mutation=index), self.assertRaises(AssertionError):
                static.composition(bad)
        self.assertEqual(static.git_blob(self.helper), THREE_STATIC_GIT)

    def test_actual_mult_fourteen_pins_precede_ast_and_other_components_do_no_io(self):
        import linux_clock_mult_shift_native_cases as adapter
        current = complete_block(self.current, "source_paths")
        insertion = ('    if subject["name"] == "clock_mult_shift":\n'
                     '        paths.update(subject["cases"].author_data_paths(ROOT, component=subject["name"]))\n')
        self.assertEqual(current.count(insertion), 1)
        self.assertLess(current.index(insertion), current.index("    pending = list(paths)"))
        self.assertEqual(current.replace(insertion, "", 1),
                         complete_block(self.ancestor, "source_paths"))
        self.assertEqual(mult_data_branch(self.current, ROOT, self.subject),
                         {ROOT / pin["path"] for pin in adapter.AUTHOR_DATA_PINS})
        self.assertEqual(len(adapter.AUTHOR_DATA_PINS), 14)
        class ForbiddenCases:
            def author_data_paths(self, *args, **kwargs):
                raise AssertionError("other component must not touch mult_shift data")
        for name in literal_assignment(self.ancestor, "COMPONENTS"):
            self.assertEqual(mult_data_branch(self.current, object(),
                                              {"name": name, "cases": ForbiddenCases()}), set())
        lock = json.loads((ROOT / "compatibility/native-linux-clock-mult-shift-v1-linux-source-lock.json").read_bytes())
        expected = {ROOT / "compatibility/native-linux-clock-mult-shift-v1-linux-source-lock.json"}
        expected.update(ROOT / pin["local_path"] for pin in lock["files"])
        self.assertEqual(len(lock["files"]), 11)
        self.assertEqual(self.functions["locked_linux_paths"](self.subject), expected)

    def test_actual_mult_2178_rows_and_complete_synthetic_roots_at_eight_offsets(self):
        self.assertEqual(len(self.rows), 2178)
        result = mult_model_journal(self.subject, self.functions, self.rows)
        self.assertEqual(result["rows"], 17424)
        self.assertEqual(result["complete_synthetic_root_span_bytes"], 1319208)
        self.assertEqual((result["successes"], result["refusals"]), (16200, 1224))
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])

    def test_actual_mult_packed_fields_full_raw_words_and_errno_are_distinct(self):
        mask, u32 = (1 << 64) - 1, (1 << 32) - 1
        case = {"id": "wide-packed-fields", "entry": MULT_EXPORT, "output_index": 3,
                "args": ((1 << 63) + 1, mask, (1 << 32), bytearray(b"\xa5" * 8))}
        status, output = self.subject["cases"].expected(case)
        self.assertEqual(status, 0)
        self.assertEqual(bytes(output[3]), (u32 - 1).to_bytes(4, "little") + b"\0" * 4)
        for alignment in range(8):
            good = cyc_observation(case, alignment, self.functions, self.subject)
            self.assertEqual(self.functions["validate_observation"](case, alignment, good, self.subject),
                             72 + alignment)
            for wrong in (u32 - 1, mask - 21, -1, False, 0.0):
                with self.assertRaises(AssertionError):
                    self.functions["validate_observation"](case, alignment, dict(good, result=wrong), self.subject)
            for index in range(3):
                words = list(case["args"]); words[index] &= u32
                changed = dict(good, arguments=self.functions["encoded_arguments"](words))
                with self.assertRaises(AssertionError):
                    self.functions["validate_observation"](case, alignment, changed, self.subject)
        invalid = {"id": "normalized-zero-source", "entry": MULT_EXPORT, "output_index": 3,
                   "args": (1 << 32, mask, mask, bytearray(b"\x5a" * 8))}
        status, after = self.subject["cases"].expected(invalid)
        self.assertEqual(status, mask - 21)
        self.assertEqual(after, invalid["args"])

    def test_actual_mult_observer_refuses_either_field_guards_and_geometry_changes(self):
        for length, source in ((0, 1), (7, 1), (8, 0), (8, 1), (9, 1), (64, 1)):
            case = {"id": "packed-geometry", "entry": MULT_EXPORT, "output_index": 3,
                    "args": (source, (1 << 32) - 1, 0, bytearray(b"\x96" * length))}
            for alignment in range(8):
                good = cyc_observation(case, alignment, self.functions, self.subject)
                self.functions["validate_observation"](case, alignment, good, self.subject)
                root = good["roots"][0]
                before, after = bytes.fromhex(root["before_hex"]), bytes.fromhex(root["after_hex"])
                variants = []
                for position in {0, 31 + alignment, len(after) - 1,
                                 min(32 + alignment, len(after) - 1),
                                 min(36 + alignment, len(after) - 1),
                                 min(39 + alignment, len(after) - 1)}:
                    bad = bytearray(after); bad[position] ^= 1
                    variants.append(dict(root, after_hex=bad.hex()))
                bad = bytearray(before); bad[-1] ^= 1
                variants.extend((dict(root, before_hex=bad.hex()), dict(root, index=0),
                                 dict(root, address=root["address"] + 1),
                                 dict(root, allocation_address=-1),
                                 dict(root, address=(1 << 64) + root["address"])))
                for changed in variants:
                    with self.assertRaises(AssertionError):
                        self.functions["validate_observation"](
                            case, alignment, dict(good, roots=[changed]), self.subject)
                for changed in (dict(good, roots=[]), dict(good, roots=[root, root]),
                                dict(good, alignment=(alignment + 1) % 8)):
                    with self.assertRaises(AssertionError):
                        self.functions["validate_observation"](case, alignment, changed, self.subject)
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])

    def test_actual_mult_all_machine_functions_and_five_word_marshal_unchanged(self):
        old_nodes = [node for node in ast.parse(self.ancestor).body
                     if isinstance(node, (ast.FunctionDef, ast.ClassDef))]
        for node in old_nodes:
            if node.name not in {"source_paths", "campaign_alignments"}:
                self.assertEqual(complete_block(self.current, node.name),
                                 complete_block(self.ancestor, node.name), node.name)
        self.assertEqual(len(old_nodes), len([node for node in ast.parse(self.current).body
                                             if isinstance(node, (ast.FunctionDef, ast.ClassDef))]))
        for name in ("run_host", "verify_host", "loaded_exports", "GuardedRoot",
                     "validate_observation", "inspect_object", "text_binding",
                     "measure_stack", "build", "verify_build"):
            self.assertEqual(complete_block(self.current, name), complete_block(self.ancestor, name))
        export, = self.subject["exports"]
        self.assertEqual(sum(2 if code in (6, 7) else 1 for code in export["parameter_codes"]), 5)
        self.assertEqual([index for index, code in enumerate(export["parameter_codes"])
                          if code in (6, 7)], [3])
        self.assertIn("function.restype = ctypes.c_uint64", complete_block(self.current, "loaded_exports"))
        self.assertNotIn("ctypes.c_bool", self.current)
        self.assertEqual(check_gnu_link_command_contract(self.helper.decode())["recorded_argument_count"], 10)

    def test_actual_mult_seventh_launcher_branch_preserves_all_source_observations(self):
        current = restore_limits_if_current((ROOT / CYC_LAUNCHER).read_text())
        parent = restore_mult_text(current, MULT_LAUNCHER_EDITS, MULT_LAUNCHER_GIT, CYC_LAUNCHER_GIT)
        self.assertEqual(parent, (ROOT / MULT_LAUNCHER_PARENT).read_text())
        old = literal_assignment(parent, "COMPONENTS")
        new = literal_assignment(current, "COMPONENTS")
        self.assertEqual({name: new[name] for name in old}, old)
        self.assertEqual(set(new) - set(old), {MULT_COMPONENT})
        config = new[MULT_COMPONENT]
        self.assertEqual(config["tests"], [
            ["tests/test_author_linux_clock_mult_shift_v1.py", "ClockMultShiftAuthorControls", 10],
            ["tests/test_linux_clock_mult_shift_v1.py", "ClockMultShiftControls", 14]])
        self.assertEqual((config["expected_tests"], config["expected_vectors"]), (24, 2178))
        self.assertEqual(config["source_commit"], "af6e10858a9cce163da9afbdfb676c46fcf1adff")
        self.assertEqual(config["evidence_env"], "HEPTA_CLOCK_MULT_CONTROL_WORK")
        self.assertEqual(config["evidence_kind"], "mult_shift_globals")
        self.assertEqual(set(config["input_paths"]), set(MULT_SOURCE_PINS))
        old_pins = literal_assignment(parent, "SOURCE_PIN_TABLE")
        new_pins = literal_assignment(current, "SOURCE_PIN_TABLE")
        self.assertEqual({name: new_pins[name] for name in old_pins}, old_pins)
        self.assertEqual(len(new_pins), 104)
        self.assertEqual(sum(row["expected_tests"] for row in new.values()), 120)
        self.assertEqual(sum(row["expected_vectors"] for row in new.values()), 60362)
        for name in ("under", "identity", "emit_json", "require_root_output", "read_inputs",
                     "inventory", "copy_stage", "exact_tests", "main"):
            self.assertEqual(complete_block(current, name), complete_block(parent, name))
        body = complete_block(current, "run_controls")
        for edit in reversed(MULT_LAUNCHER_EDITS):
            if edit["new"] in body:
                body = body.replace(edit["new"], edit["old"], 1)
        self.assertEqual(body, complete_block(parent, "run_controls"))
        collector = ast.parse(complete_block(current, "mult_shift_evidence")).body[0]
        namespace = {}
        exec(compile(ast.Module(body=[collector], type_ignores=[]),
                     "mult-shift-observation-collection.pure-control", "exec"), namespace)
        wide = [{"word": (1 << 64) - 1, "full_hex": "feffffff00000000"}]
        names = ("CORPUS_OBSERVATIONS", "GOLDEN_OBSERVATIONS", "MUTANT_OBSERVATIONS",
                 "DIVIDER_OBSERVATIONS", "PROPERTY_OBSERVATIONS", "PARSER_OBSERVATIONS")
        model = {name: copy.deepcopy(wide) for name in names}
        refusal = [{"path": "literal", "error": "expected refusal"}]
        spaces = {config["tests"][-1][0]: model,
                  config["tests"][0][0]: {"SOURCE_REFUSALS": refusal}}
        class OriginalCounter:
            COUNTERS = {"calls": 2147, "instructions": (1 << 64) - 1}
        vectors, evidence, counters = namespace["mult_shift_evidence"](spaces, config, OriginalCounter)
        self.assertEqual(vectors, wide)
        self.assertEqual({key: evidence[key] for key in ("goldens", "mutants", "divider", "properties", "parser")},
                         {key: wide for key in ("goldens", "mutants", "divider", "properties", "parser")})
        self.assertEqual(evidence["source_refusals"], refusal)
        self.assertEqual(counters, OriginalCounter.COUNTERS)
        self.assertIsNot(counters, OriginalCounter.COUNTERS)
        self.assertEqual(model, {name: wide for name in names})

    def test_actual_mult_launcher_stages_exact_24_inputs_and_refuses_drift(self):
        current = (ROOT / CYC_LAUNCHER).read_text()
        config = literal_assignment(current, "COMPONENTS")[MULT_COMPONENT]
        pins = {name: literal_assignment(current, "SOURCE_PIN_TABLE")[name]
                for name in config["input_paths"]}
        self.assertEqual(pins, MULT_SOURCE_PINS)
        functions = pure_leaf_entry_filesystem(current)
        with tempfile.TemporaryDirectory(prefix="mult-shift-entry-", dir=OUTPUT) as folder:
            base = Path(folder).resolve()
            before, buffers = functions["read_inputs"](ROOT, pins)
            stage = base / "HeptaKernel"
            staged = functions["copy_stage"](ROOT, stage, before, buffers, pins)
            self.assertEqual(functions["inventory"](stage, pins), set(pins))
            self.assertEqual({name: {key: row[key] for key in ("bytes", "sha256", "git_blob", "mode")}
                              for name, row in staged.items()}, pins)
            for path, class_name, count in config["tests"]:
                self.assertEqual(len(functions["exact_tests"](buffers[path], class_name, count)), count)
            victim = stage / "src/linux_clock_mult_shift_v1.hepta"
            raw = victim.read_bytes(); victim.write_bytes(raw + b"\n")
            with self.assertRaises(ValueError):
                functions["read_inputs"](stage, pins)
            victim.write_bytes(raw); victim.chmod(0o600)
            with self.assertRaises(ValueError):
                functions["read_inputs"](stage, pins)
            victim.chmod(0o644)
            extra = stage / "not-declared"
            extra.write_bytes(b"x")
            with self.assertRaises(ValueError):
                functions["inventory"](stage, pins)
            extra.unlink()
            self.assertEqual(set(functions["read_inputs"](stage, pins)[0]), set(pins))
        # Only configuration/staging is checked here; original 24 HIA controls are not rerun.
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])

    def test_actual_mult_make_workflow_inverse_preserves_macro_and_all_prior_jobs(self):
        make = restore_limits_if_current((ROOT / "tools/linux_time64_native.mk").read_text())
        workflow = restore_limits_if_current((ROOT / ".github/workflows/native-linux-time64-values-v1.yml").read_text())
        old_make = restore_mult_text(make, MULT_MAKE_EDITS, MULT_MAKE_GIT, CYC_MAKE_GIT)
        old_workflow = restore_mult_text(workflow, MULT_WORKFLOW_EDITS,
                                        MULT_WORKFLOW_GIT, CYC_WORKFLOW_GIT)
        recipe = ('test-linux-time64-clock_mult_shift-source:\n'
                  '\t$(call time64_alias_logged,clock-mult-shift-source,tools/run_linux_ktime_leaf_checks.py'
                  ' --component clock_mult_shift --output "$(TIME64_NATIVE_WORK)/clock-mult-shift-source")\n')
        self.assertEqual(make.count(recipe), 1)
        self.assertEqual(make[make.index("build-linux-time64-native:\n"):],
                         old_make[old_make.index("build-linux-time64-native:\n"):])
        self.assertEqual(make[make.index("define time64_alias_logged\n"):make.index("\nendef")],
                         old_make[old_make.index("define time64_alias_logged\n"):old_make.index("\nendef")])
        new_filters = {"src/linux_clock_mult_shift*", "compatibility/*clock-mult-shift*",
                       "tests/*clock_mult_shift*", "tools/*clock_mult_shift*", "docs/*clock-mult-shift*",
                       "tests/linux_reference/clock_mult_shift_locked/**",
                       "tests/fixtures/linux_clock_mult_shift_v1/**",
                       "tests/fixtures/linux_clock_mult_shift_native_integration/**"}
        for event in ("push", "pull_request"):
            current = clock_workflow_patterns(workflow, event)
            previous = clock_workflow_patterns(old_workflow, event)
            self.assertEqual([path for path in current if path not in new_filters], previous)
            self.assertTrue(new_filters <= set(current))
            for relative in {path.relative_to(ROOT).as_posix() for path in mult_inputs()}:
                self.assertTrue(any(github_path_pattern(relative, pattern) for pattern in current),
                                (event, relative))
        self.assertEqual(workflow.count(", clock_mult_shift]"), 1)
        self.assertEqual(workflow[workflow.index("\npermissions:\n"):].replace(
            ", clock_mult_shift]", "]", 1), old_workflow[old_workflow.index("\npermissions:\n"):])
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])

    def test_actual_mult_full_source_identities_and_independent_adapter_routing(self):
        for relative, pin in {**MULT_SOURCE_PINS, **MULT_CURRENT_FILES}.items():
            path = ROOT / relative
            self.assertTrue(path.resolve() == path and path.is_file() and not path.is_symlink())
            raw = path.read_bytes()
            self.assertEqual({"bytes": len(raw), "sha256": static.sha(raw),
                              "git_blob": static.git_blob(raw),
                              "mode": stat.S_IMODE(path.stat().st_mode)}, pin, relative)
        self.assertEqual(static.git_blob((ROOT / MULT_CONTROL_PARENT).read_bytes()), MULT_CONTROL_PARENT_GIT)
        self.assertEqual(static.git_blob((ROOT / MULT_LAUNCHER_PARENT).read_bytes()), MULT_LAUNCHER_PARENT_GIT)
        self.assertEqual(len(cyc_inputs()), 144)
        self.assertEqual(len(mult_inputs()), 163)
        adapter_source = (ROOT / "tests/linux_clock_mult_shift_native_cases.py").read_text()
        self.assertIn("return source_reference.expected(case)", complete_block(adapter_source, "expected"))
        self.assertIn("source_cases.selected_cases()", complete_block(adapter_source, "selected_cases"))
        self.assertNotIn("linux_time64_native", adapter_source)
        for row in self.rows:
            initial = self.functions["encoded_arguments"](row["args"])
            self.assertEqual(self.subject["cases"].expected(row), self.subject["reference"].expected(row))
            self.assertEqual(self.functions["encoded_arguments"](row["args"]), initial)
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])


# Begin current limits integration; full original ancestors are explicit data.
LIMITS_COMPONENT = "clocksource_limits"
LIMITS_EXPORTS = ("native_linux_clocksource_max_adjustment_v1", "native_linux_clocksource_max_raw_delta_v1", "native_linux_clocks_max_nsecs_v1")
LIMITS_CONTROL_PARENT = "tests/fixtures/linux_clocksource_limits_native_integration/test_linux_time64_native_static.mult_shift.py.txt"
LIMITS_CONTROL_PARENT_GIT = "d1d2b57c46c9bec2d7ff6f7988fb8031d58f4297"
LIMITS_LAUNCHER_PARENT = "tests/fixtures/linux_clocksource_limits_native_integration/run_linux_ktime_leaf_checks.mult_shift.py.txt"
LIMITS_NATIVE_GIT = "c011a66d731cf332c3e1b7f9cd8aef6dc2ee841f"
LIMITS_LAUNCHER_GIT = "4cf439e9bc6cb4f37ba9f538e0c1309b048ac1af"
LIMITS_MAKE_GIT = "458f19c7d0f72888ff33fec4c6e796f2d2b968b5"
LIMITS_WORKFLOW_GIT = "9d6dea383703d08dd8a8fb79150826e2a95bcdf5"
LIMITS_BLOCK_START = "\n# Begin current limits integration; full original ancestors are explicit data.\n"
LIMITS_BLOCK_END = "# End current limits integration.\n\n"
LIMITS_SYNTHETIC_EVIDENCE = {}
LIMITS_NATIVE_EDITS = json.loads(r'''[
  {
    "label": "sixteenth component registry",
    "old": "    \"clock_mult_shift\": \"linux_clock_mult_shift_v1\",\n}",
    "new": "    \"clock_mult_shift\": \"linux_clock_mult_shift_v1\",\n    \"clocksource_limits\": \"linux_clocksource_limits_v1\",\n}"
  },
  {
    "label": "adapter provides original cases and ordered export reference",
    "old": "    \"clock_mult_shift\": (\"linux_clock_mult_shift_native_cases\", \"linux_clock_mult_shift_v1_reference\"),\n}",
    "new": "    \"clock_mult_shift\": (\"linux_clock_mult_shift_native_cases\", \"linux_clock_mult_shift_v1_reference\"),\n    \"clocksource_limits\": (\"linux_clocksource_limits_native_cases\", \"linux_clocksource_limits_native_cases\"),\n}"
  },
  {
    "label": "component scoped sixteen data pins before AST traversal",
    "old": "    if subject[\"name\"] == \"clock_mult_shift\":\n        paths.update(subject[\"cases\"].author_data_paths(ROOT, component=subject[\"name\"]))\n    paths.add(ROOT / \"src/linux_dirent64_batch.hepta\")",
    "new": "    if subject[\"name\"] == \"clock_mult_shift\":\n        paths.update(subject[\"cases\"].author_data_paths(ROOT, component=subject[\"name\"]))\n    if subject[\"name\"] == \"clocksource_limits\":\n        paths.update(subject[\"cases\"].author_data_paths(ROOT, component=subject[\"name\"]))\n    paths.add(ROOT / \"src/linux_dirent64_batch.hepta\")"
  },
  {
    "label": "eight passes only for new component; scalar repetitions separately labelled",
    "old": "def campaign_alignments(subject):\n    if subject.get(\"name\") == \"clock_mult_shift\":",
    "new": "def campaign_alignments(subject):\n    if subject.get(\"name\") == \"clocksource_limits\":\n        return (0, 1, 2, 3, 4, 5, 6, 7)\n    if subject.get(\"name\") == \"clock_mult_shift\":"
  }
]''')
LIMITS_LAUNCHER_EDITS = json.loads(r'''[
  {
    "old": "expected_tests\": 24,\n    \"source_commit\": \"af6e10858a9cce163da9afbdfb676c46fcf1adff\"\n  }\n}",
    "new": "expected_tests\": 24,\n    \"source_commit\": \"af6e10858a9cce163da9afbdfb676c46fcf1adff\"\n  },\n  \"clocksource_limits\": {\n    \"tests\": [\n      [\n        \"tests/test_author_linux_clocksource_limits_v1.py\",\n        \"ClocksourceLimitsAuthorControls\",\n        10\n      ],\n      [\n        \"tests/test_linux_clocksource_limits_v1.py\",\n        \"ClocksourceLimitsControls\",\n        16\n      ]\n    ],\n    \"expected_vectors\": 4910,\n    \"text_module\": \"linux_clocksource_limits_v1_text\",\n    \"evidence_env\": \"HEPTA_CLOCK_LIMITS_CONTROL_WORK\",\n    \"evidence_kind\": \"limits_globals\",\n    \"input_paths\": [\n      \"compatibility/hia-link-disjoint-toolchain-lock.json\",\n      \"compatibility/native-linux-clocksource-limits-v1-abi.json\",\n      \"compatibility/native-linux-clocksource-limits-v1-linux-source-lock.json\",\n      \"docs/native-linux-clocksource-limits-v1-draft.md\",\n      \"docs/native-linux-clocksource-limits-v1-review.md\",\n      \"docs/native-linux-clocksource-limits-v1.md\",\n      \"src/linux_clocksource_limits_v1.hepta\",\n      \"tests/fixtures/linux_clocksource_limits_v1/candidate_author.py.txt\",\n      \"tests/fixtures/linux_clocksource_limits_v1/linux_clock_mult_shift_v1_text.py.txt\",\n      \"tests/fixtures/linux_clocksource_limits_v1/linux_ktime_units_v1.hepta.txt\",\n      \"tests/fixtures/linux_clocksource_limits_v1/literal_goldens.py.txt\",\n      \"tests/linux_clocksource_limits_v1_cases.py\",\n      \"tests/linux_clocksource_limits_v1_reference.py\",\n      \"tests/linux_clocksource_limits_v1_text.py\",\n      \"tests/linux_reference/clocksource_limits_locked/arch/x86/include/asm/div64.h\",\n      \"tests/linux_reference/clocksource_limits_locked/arch/x86/include/uapi/asm/bitsperlong.h\",\n      \"tests/linux_reference/clocksource_limits_locked/include/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/clocksource_limits_locked/include/asm-generic/div64.h\",\n      \"tests/linux_reference/clocksource_limits_locked/include/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/clocksource_limits_locked/include/linux/clocksource.h\",\n      \"tests/linux_reference/clocksource_limits_locked/include/linux/types.h\",\n      \"tests/linux_reference/clocksource_limits_locked/include/uapi/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/clocksource_limits_locked/include/uapi/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/clocksource_limits_locked/include/uapi/linux/types.h\",\n      \"tests/linux_reference/clocksource_limits_locked/kernel/time/clocksource.c\",\n      \"tests/test_author_linux_clocksource_limits_v1.py\",\n      \"tests/test_linux_clocksource_limits_v1.py\",\n      \"tools/author_linux_clocksource_limits_v1.py\"\n    ],\n    \"expected_tests\": 26,\n    \"source_commit\": \"4ef759d77e60c8cca551a38a84182d50e715d5a6\"\n  }\n}",
    "count": 1
  },
  {
    "old": "9994a3d89b1d5ee49d969ab681\",\n    \"mode\": 420,\n    \"sha256\": \"0644d06ef2f344a66070607b7efd8392db83a1806c9baad0ae73aae8cacc534f\"\n  }\n}",
    "new": "9994a3d89b1d5ee49d969ab681\",\n    \"mode\": 420,\n    \"sha256\": \"0644d06ef2f344a66070607b7efd8392db83a1806c9baad0ae73aae8cacc534f\"\n  },\n  \"compatibility/native-linux-clocksource-limits-v1-abi.json\": {\n    \"bytes\": 3702,\n    \"git_blob\": \"8277cfcfef4b4a3c829904240ae68ad3cf244580\",\n    \"mode\": 420,\n    \"sha256\": \"b283d517c5f1b64b8e4faa897d50cb66b9e9a0c36f20dd5e73bfcfcd0be1646f\"\n  },\n  \"compatibility/native-linux-clocksource-limits-v1-linux-source-lock.json\": {\n    \"bytes\": 9995,\n    \"git_blob\": \"716e8fb2cfdd1dbbb079a09f97e78566234c1338\",\n    \"mode\": 420,\n    \"sha256\": \"0e638f0ec7e2e908aefb39253941c6892da3a11b20ebce9e05f76278194e3b1c\"\n  },\n  \"docs/native-linux-clocksource-limits-v1-draft.md\": {\n    \"bytes\": 2405,\n    \"git_blob\": \"821840fc7d312284715f7a2a837af2601375172b\",\n    \"mode\": 420,\n    \"sha256\": \"61dd1b69719c54b2a9d247c48ad46ac79b2510b2347468a1f1b024d0e6fcc342\"\n  },\n  \"docs/native-linux-clocksource-limits-v1-review.md\": {\n    \"bytes\": 2570,\n    \"git_blob\": \"77673c7e85403f0f0c59b128f117944675739b95\",\n    \"mode\": 420,\n    \"sha256\": \"f572deeb05fddc5d5a7094d1fa61332e9e018a3f3c0856d8e6d72629486ce588\"\n  },\n  \"docs/native-linux-clocksource-limits-v1.md\": {\n    \"bytes\": 7265,\n    \"git_blob\": \"1775db00a6cbb93fab2cba3ed141600716cf3e87\",\n    \"mode\": 420,\n    \"sha256\": \"6611c64096bea863e6a40c2ef7d01e1fd31850e37d30e7038eaea123930653fe\"\n  },\n  \"src/linux_clocksource_limits_v1.hepta\": {\n    \"bytes\": 9449,\n    \"git_blob\": \"ae58e8cb1be90044fba17f7ab44b910e8e2701b5\",\n    \"mode\": 420,\n    \"sha256\": \"bf02be46a6e217cbae3748d4bbd839aa98e6e7d8c927ac071e17bbc3fb9a4a0f\"\n  },\n  \"tests/fixtures/linux_clocksource_limits_v1/candidate_author.py.txt\": {\n    \"bytes\": 14196,\n    \"git_blob\": \"4a94dd7054a2fb6e7af21501eb31a174ff84ea8b\",\n    \"mode\": 420,\n    \"sha256\": \"2011ef026a5ae4f11319a4fc49f8ca6c7cad1e7f974a97a31a5e06bc4b55e701\"\n  },\n  \"tests/fixtures/linux_clocksource_limits_v1/linux_clock_mult_shift_v1_text.py.txt\": {\n    \"bytes\": 17917,\n    \"git_blob\": \"0c05b820fd9f5b4a9aed8d81be569991b8fc2c77\",\n    \"mode\": 420,\n    \"sha256\": \"f6e079e3c41110d25709fd6d1d42535827789bae8ff12d62aa7d8a258fec507b\"\n  },\n  \"tests/fixtures/linux_clocksource_limits_v1/linux_ktime_units_v1.hepta.txt\": {\n    \"bytes\": 5278,\n    \"git_blob\": \"6596b3f8b21e83a563569c7aa0aee4a995cccbdd\",\n    \"mode\": 420,\n    \"sha256\": \"79a65870741481189201a10d1cf5eac1d43d267ff88f1868353e16831648f36d\"\n  },\n  \"tests/fixtures/linux_clocksource_limits_v1/literal_goldens.py.txt\": {\n    \"bytes\": 1392,\n    \"git_blob\": \"3453b68afa0652f046293a9aeb1115b0c2e00984\",\n    \"mode\": 420,\n    \"sha256\": \"a719ec9f43014b6ed383b9fa946ecb3bf27dc361565966dc44a53281d9dd3c42\"\n  },\n  \"tests/linux_clocksource_limits_v1_cases.py\": {\n    \"bytes\": 2602,\n    \"git_blob\": \"e7ed52db68a0142d25b636f097f249b0cdc46ee8\",\n    \"mode\": 420,\n    \"sha256\": \"565b1bc42228526fba7995a5cd6fb0f53b92ac453759fc4bb428b63a9082d448\"\n  },\n  \"tests/linux_clocksource_limits_v1_reference.py\": {\n    \"bytes\": 1457,\n    \"git_blob\": \"bfabfdb9ba3060fb8710adf17125cb7ff2f07adb\",\n    \"mode\": 420,\n    \"sha256\": \"e5d8cfa4699f5dc315aac5d9523c5ba8030056441eef145171d9f754db371b9e\"\n  },\n  \"tests/linux_clocksource_limits_v1_text.py\": {\n    \"bytes\": 18178,\n    \"git_blob\": \"9d828bd016cec2769b639bcc35c44853a702015f\",\n    \"mode\": 420,\n    \"sha256\": \"773d5b5da352eb9b2f4babfdb58d69937e97d686fd739694a2b395d84fd24519\"\n  },\n  \"tests/linux_reference/clocksource_limits_locked/arch/x86/include/asm/div64.h\": {\n    \"bytes\": 3113,\n    \"git_blob\": \"8a2d343f977ec788f29104b1fa76c7f3b7576e47\",\n    \"mode\": 420,\n    \"sha256\": \"db53b75a92cb42107f5e7e98fabd6bff05a04720ad110755facaad5eac34a7fb\"\n  },\n  \"tests/linux_reference/clocksource_limits_locked/arch/x86/include/uapi/asm/bitsperlong.h\": {\n    \"bytes\": 321,\n    \"git_blob\": \"5d72c84588388793d0d54a21b8252c48af3347d6\",\n    \"mode\": 420,\n    \"sha256\": \"8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43\"\n  },\n  \"tests/linux_reference/clocksource_limits_locked/include/asm-generic/bitsperlong.h\": {\n    \"bytes\": 1466,\n    \"git_blob\": \"90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0\",\n    \"mode\": 420,\n    \"sha256\": \"58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b\"\n  },\n  \"tests/linux_reference/clocksource_limits_locked/include/asm-generic/div64.h\": {\n    \"bytes\": 6173,\n    \"git_blob\": \"25e7b4b58dcf55a395b9db72e01f2cd220da58a0\",\n    \"mode\": 420,\n    \"sha256\": \"288acb881f07893b78dde25bd9df2185db53442a38dc42de4ece20e34a7ccdb9\"\n  },\n  \"tests/linux_reference/clocksource_limits_locked/include/asm-generic/int-ll64.h\": {\n    \"bytes\": 863,\n    \"git_blob\": \"a248545f1e18ca3919a3971fa2df23ec09194807\",\n    \"mode\": 420,\n    \"sha256\": \"6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a\"\n  },\n  \"tests/linux_reference/clocksource_limits_locked/include/linux/clocksource.h\": {\n    \"bytes\": 11900,\n    \"git_blob\": \"283d7297aa79bf48aafa4c21b3b178f491963c56\",\n    \"mode\": 420,\n    \"sha256\": \"1ee6bfd650f9a7daa0fd566336860a525338046eb9ffa46ebc5762dbf8ce4d97\"\n  },\n  \"tests/linux_reference/clocksource_limits_locked/include/linux/types.h\": {\n    \"bytes\": 7039,\n    \"git_blob\": \"53e0adca4b9fb516e5b7bbcaadeced855fa567b2\",\n    \"mode\": 420,\n    \"sha256\": \"d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6\"\n  },\n  \"tests/linux_reference/clocksource_limits_locked/include/uapi/asm-generic/bitsperlong.h\": {\n    \"bytes\": 1107,\n    \"git_blob\": \"fadb3f857f2855db40dca88333d977e6a51b4c11\",\n    \"mode\": 420,\n    \"sha256\": \"fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6\"\n  },\n  \"tests/linux_reference/clocksource_limits_locked/include/uapi/asm-generic/int-ll64.h\": {\n    \"bytes\": 879,\n    \"git_blob\": \"1ed06964257c384b9a8cb0df90a650d043f8f232\",\n    \"mode\": 420,\n    \"sha256\": \"faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc\"\n  },\n  \"tests/linux_reference/clocksource_limits_locked/include/uapi/linux/types.h\": {\n    \"bytes\": 2035,\n    \"git_blob\": \"48b933938877d95d6c2a412ed2d7b2e62ace2797\",\n    \"mode\": 420,\n    \"sha256\": \"f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd\"\n  },\n  \"tests/linux_reference/clocksource_limits_locked/kernel/time/clocksource.c\": {\n    \"bytes\": 44001,\n    \"git_blob\": \"58c0ca11cdc5a5923632c9ef10e0a9f7cf798fb5\",\n    \"mode\": 420,\n    \"sha256\": \"b5000d02b088d5e6c72a2059d81499daeed0bb488e26e4cbbd7f8364ed89a217\"\n  },\n  \"tests/test_author_linux_clocksource_limits_v1.py\": {\n    \"bytes\": 11853,\n    \"git_blob\": \"db6f6e21f9e3cd0a4bb038f0c46aef02e6164636\",\n    \"mode\": 420,\n    \"sha256\": \"e9e5d8e951d23d2ee77edc06da4cb1c279a079e757fa7f5cd22349e3237ff4a4\"\n  },\n  \"tests/test_linux_clocksource_limits_v1.py\": {\n    \"bytes\": 27823,\n    \"git_blob\": \"99a5b86d72662efad47cf5ce5a1962cf1a503549\",\n    \"mode\": 420,\n    \"sha256\": \"6b0eae8cb44d0f18d8983876443189dcbe5567978220c36233f7049202ac0405\"\n  },\n  \"tools/author_linux_clocksource_limits_v1.py\": {\n    \"bytes\": 45109,\n    \"git_blob\": \"83408a1828d1fa39d19d5a8d2ee31a4655bac09f\",\n    \"mode\": 420,\n    \"sha256\": \"b4f62994e3cf67d12c308e676e6f6abcb0d6e83928a743cb0b62db6f0d7e3a35\"\n  }\n}",
    "count": 1
  },
  {
    "old": "def run_controls(root, output, driver_before, component):",
    "new": "def limits_evidence(namespaces, config, text_module):\n    \"\"\"Collect the complete original lists without replaying HIA or the oracle.\"\"\"\n    model = namespaces.get(config[\"tests\"][-1][0], {})\n    author = namespaces.get(config[\"tests\"][0][0], {})\n    vectors = model.get(\"CORPUS_OBSERVATIONS\", [])\n    evidence = {\n        \"goldens\": model.get(\"GOLDEN_OBSERVATIONS\", []),\n        \"mutants\": model.get(\"MUTANT_OBSERVATIONS\", []),\n        \"divider\": model.get(\"DIVIDER_OBSERVATIONS\", []),\n        \"properties\": model.get(\"PROPERTY_OBSERVATIONS\", []),\n        \"parser\": model.get(\"PARSER_OBSERVATIONS\", []),\n        \"wrong_models\": model.get(\"MODEL_WITNESSES\", []),\n        \"source_refusals\": author.get(\"SOURCE_REFUSALS\", []),\n        \"scope\": \"Original limits source/model observations; no replay or new oracle\",\n    }\n    counters = {} if text_module is None else dict(text_module.COUNTERS)\n    return vectors, evidence, counters\n\n\ndef run_controls(root, output, driver_before, component):",
    "count": 1
  },
  {
    "old": "        elif config[\"evidence_kind\"] == \"mult_shift_globals\":\n",
    "new": "        elif config[\"evidence_kind\"] == \"limits_globals\":\n            vectors, evidence, interpreter_counters = limits_evidence(\n                namespaces, config, sys.modules.get(config[\"text_module\"]))\n        elif config[\"evidence_kind\"] == \"mult_shift_globals\":\n",
    "count": 1
  }
]''')
LIMITS_MAKE_EDITS = json.loads(r'''[
  {
    "old": " test-linux-time64-clock_mult_shift-source\n",
    "new": " test-linux-time64-clock_mult_shift-source test-linux-time64-clocksource_limits-source\n",
    "count": 1
  },
  {
    "old": "build-linux-time64-native:\n",
    "new": "test-linux-time64-clocksource_limits-source:\n\t$(call time64_alias_logged,clocksource-limits-source,tools/run_linux_ktime_leaf_checks.py --component clocksource_limits --output \"$(TIME64_NATIVE_WORK)/clocksource-limits-source\")\n\nbuild-linux-time64-native:\n",
    "count": 1
  }
]''')
LIMITS_WORKFLOW_EDITS = json.loads(r'''[
  {
    "old": "      - 'tests/fixtures/linux_clock_mult_shift_native_integration/**'\n",
    "new": "      - 'tests/fixtures/linux_clock_mult_shift_native_integration/**'\n      - 'tests/linux_reference/clocksource_limits_locked/**'\n      - 'tests/fixtures/linux_clocksource_limits_v1/**'\n      - 'tests/fixtures/linux_clocksource_limits_native_integration/**'\n",
    "count": 2
  },
  {
    "old": ", clock_mult_shift]",
    "new": ", clock_mult_shift, clocksource_limits]",
    "count": 1
  }
]''')
LIMITS_SOURCE_PINS = json.loads(r'''{
  "compatibility/hia-link-disjoint-toolchain-lock.json": {
    "bytes": 4436,
    "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f",
    "mode": 420,
    "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04"
  },
  "compatibility/native-linux-clocksource-limits-v1-abi.json": {
    "bytes": 3702,
    "git_blob": "8277cfcfef4b4a3c829904240ae68ad3cf244580",
    "mode": 420,
    "sha256": "b283d517c5f1b64b8e4faa897d50cb66b9e9a0c36f20dd5e73bfcfcd0be1646f"
  },
  "compatibility/native-linux-clocksource-limits-v1-linux-source-lock.json": {
    "bytes": 9995,
    "git_blob": "716e8fb2cfdd1dbbb079a09f97e78566234c1338",
    "mode": 420,
    "sha256": "0e638f0ec7e2e908aefb39253941c6892da3a11b20ebce9e05f76278194e3b1c"
  },
  "docs/native-linux-clocksource-limits-v1-draft.md": {
    "bytes": 2405,
    "git_blob": "821840fc7d312284715f7a2a837af2601375172b",
    "mode": 420,
    "sha256": "61dd1b69719c54b2a9d247c48ad46ac79b2510b2347468a1f1b024d0e6fcc342"
  },
  "docs/native-linux-clocksource-limits-v1-review.md": {
    "bytes": 2570,
    "git_blob": "77673c7e85403f0f0c59b128f117944675739b95",
    "mode": 420,
    "sha256": "f572deeb05fddc5d5a7094d1fa61332e9e018a3f3c0856d8e6d72629486ce588"
  },
  "docs/native-linux-clocksource-limits-v1.md": {
    "bytes": 7265,
    "git_blob": "1775db00a6cbb93fab2cba3ed141600716cf3e87",
    "mode": 420,
    "sha256": "6611c64096bea863e6a40c2ef7d01e1fd31850e37d30e7038eaea123930653fe"
  },
  "src/linux_clocksource_limits_v1.hepta": {
    "bytes": 9449,
    "git_blob": "ae58e8cb1be90044fba17f7ab44b910e8e2701b5",
    "mode": 420,
    "sha256": "bf02be46a6e217cbae3748d4bbd839aa98e6e7d8c927ac071e17bbc3fb9a4a0f"
  },
  "tests/fixtures/linux_clocksource_limits_v1/candidate_author.py.txt": {
    "bytes": 14196,
    "git_blob": "4a94dd7054a2fb6e7af21501eb31a174ff84ea8b",
    "mode": 420,
    "sha256": "2011ef026a5ae4f11319a4fc49f8ca6c7cad1e7f974a97a31a5e06bc4b55e701"
  },
  "tests/fixtures/linux_clocksource_limits_v1/linux_clock_mult_shift_v1_text.py.txt": {
    "bytes": 17917,
    "git_blob": "0c05b820fd9f5b4a9aed8d81be569991b8fc2c77",
    "mode": 420,
    "sha256": "f6e079e3c41110d25709fd6d1d42535827789bae8ff12d62aa7d8a258fec507b"
  },
  "tests/fixtures/linux_clocksource_limits_v1/linux_ktime_units_v1.hepta.txt": {
    "bytes": 5278,
    "git_blob": "6596b3f8b21e83a563569c7aa0aee4a995cccbdd",
    "mode": 420,
    "sha256": "79a65870741481189201a10d1cf5eac1d43d267ff88f1868353e16831648f36d"
  },
  "tests/fixtures/linux_clocksource_limits_v1/literal_goldens.py.txt": {
    "bytes": 1392,
    "git_blob": "3453b68afa0652f046293a9aeb1115b0c2e00984",
    "mode": 420,
    "sha256": "a719ec9f43014b6ed383b9fa946ecb3bf27dc361565966dc44a53281d9dd3c42"
  },
  "tests/linux_clocksource_limits_v1_cases.py": {
    "bytes": 2602,
    "git_blob": "e7ed52db68a0142d25b636f097f249b0cdc46ee8",
    "mode": 420,
    "sha256": "565b1bc42228526fba7995a5cd6fb0f53b92ac453759fc4bb428b63a9082d448"
  },
  "tests/linux_clocksource_limits_v1_reference.py": {
    "bytes": 1457,
    "git_blob": "bfabfdb9ba3060fb8710adf17125cb7ff2f07adb",
    "mode": 420,
    "sha256": "e5d8cfa4699f5dc315aac5d9523c5ba8030056441eef145171d9f754db371b9e"
  },
  "tests/linux_clocksource_limits_v1_text.py": {
    "bytes": 18178,
    "git_blob": "9d828bd016cec2769b639bcc35c44853a702015f",
    "mode": 420,
    "sha256": "773d5b5da352eb9b2f4babfdb58d69937e97d686fd739694a2b395d84fd24519"
  },
  "tests/linux_reference/clocksource_limits_locked/arch/x86/include/asm/div64.h": {
    "bytes": 3113,
    "git_blob": "8a2d343f977ec788f29104b1fa76c7f3b7576e47",
    "mode": 420,
    "sha256": "db53b75a92cb42107f5e7e98fabd6bff05a04720ad110755facaad5eac34a7fb"
  },
  "tests/linux_reference/clocksource_limits_locked/arch/x86/include/uapi/asm/bitsperlong.h": {
    "bytes": 321,
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "mode": 420,
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43"
  },
  "tests/linux_reference/clocksource_limits_locked/include/asm-generic/bitsperlong.h": {
    "bytes": 1466,
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0",
    "mode": 420,
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b"
  },
  "tests/linux_reference/clocksource_limits_locked/include/asm-generic/div64.h": {
    "bytes": 6173,
    "git_blob": "25e7b4b58dcf55a395b9db72e01f2cd220da58a0",
    "mode": 420,
    "sha256": "288acb881f07893b78dde25bd9df2185db53442a38dc42de4ece20e34a7ccdb9"
  },
  "tests/linux_reference/clocksource_limits_locked/include/asm-generic/int-ll64.h": {
    "bytes": 863,
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
    "mode": 420,
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a"
  },
  "tests/linux_reference/clocksource_limits_locked/include/linux/clocksource.h": {
    "bytes": 11900,
    "git_blob": "283d7297aa79bf48aafa4c21b3b178f491963c56",
    "mode": 420,
    "sha256": "1ee6bfd650f9a7daa0fd566336860a525338046eb9ffa46ebc5762dbf8ce4d97"
  },
  "tests/linux_reference/clocksource_limits_locked/include/linux/types.h": {
    "bytes": 7039,
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420,
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6"
  },
  "tests/linux_reference/clocksource_limits_locked/include/uapi/asm-generic/bitsperlong.h": {
    "bytes": 1107,
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
    "mode": 420,
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6"
  },
  "tests/linux_reference/clocksource_limits_locked/include/uapi/asm-generic/int-ll64.h": {
    "bytes": 879,
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420,
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc"
  },
  "tests/linux_reference/clocksource_limits_locked/include/uapi/linux/types.h": {
    "bytes": 2035,
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420,
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd"
  },
  "tests/linux_reference/clocksource_limits_locked/kernel/time/clocksource.c": {
    "bytes": 44001,
    "git_blob": "58c0ca11cdc5a5923632c9ef10e0a9f7cf798fb5",
    "mode": 420,
    "sha256": "b5000d02b088d5e6c72a2059d81499daeed0bb488e26e4cbbd7f8364ed89a217"
  },
  "tests/test_author_linux_clocksource_limits_v1.py": {
    "bytes": 11853,
    "git_blob": "db6f6e21f9e3cd0a4bb038f0c46aef02e6164636",
    "mode": 420,
    "sha256": "e9e5d8e951d23d2ee77edc06da4cb1c279a079e757fa7f5cd22349e3237ff4a4"
  },
  "tests/test_linux_clocksource_limits_v1.py": {
    "bytes": 27823,
    "git_blob": "99a5b86d72662efad47cf5ce5a1962cf1a503549",
    "mode": 420,
    "sha256": "6b0eae8cb44d0f18d8983876443189dcbe5567978220c36233f7049202ac0405"
  },
  "tools/author_linux_clocksource_limits_v1.py": {
    "bytes": 45109,
    "git_blob": "83408a1828d1fa39d19d5a8d2ee31a4655bac09f",
    "mode": 420,
    "sha256": "b4f62994e3cf67d12c308e676e6f6abcb0d6e83928a743cb0b62db6f0d7e3a35"
  }
}''')
LIMITS_CURRENT_FILES = json.loads(r'''{
  "tests/linux_time64_native.py": {
    "bytes": 52853,
    "git_blob": "264d5a949a17af1871b7e170bdc6bec43ea4ed3f",
    "mode": 420,
    "sha256": "ab32a4f41a1607384bc49bb60e73b7b92a9602eafa53c2c38f539c56c469e138"
  },
  "tools/run_linux_ktime_leaf_checks.py": {
    "bytes": 89775,
    "git_blob": "07dfc489e3992ea0a267e1e7053fad1571e5eeec",
    "mode": 420,
    "sha256": "b693e7e6a06da3630dcddab2cfa8c50c5438263078959108e6732770c6e0a498"
  },
  "tools/linux_time64_native.mk": {
    "bytes": 13734,
    "git_blob": "35f18772c2283ff8fdc3bbeadc685c20d66cd659",
    "mode": 420,
    "sha256": "bf808c4c68cca9e892622004eae98fe4f84c3942e5c0aaa2e9f5d85f6df1e93b"
  },
  ".github/workflows/native-linux-time64-values-v1.yml": {
    "bytes": 15175,
    "git_blob": "21d7f50e885fbe9ce042a6f3db03633f5e2561b3",
    "mode": 420,
    "sha256": "778961b01e7baf3b2e418da95cba60f66646167846b1b92d1fc3950475a253c9"
  },
  "docs/native-linux-clocksource-limits-v1-shared-integration.md": {
    "bytes": 6504,
    "sha256": "94399aa3fe3ec688e6a4da3b29ae41633cf7179e5e7a12955cc5d7dbb25371d9",
    "git_blob": "871bb3178864e9e55d4c10388d6757cb84af8b17",
    "mode": 420
  },
  "docs/native-linux-clocksource-limits-v1-native-integration.md": {
    "bytes": 9710,
    "git_blob": "b558fc24dc276cc9634396f2589115c37e6902a7",
    "mode": 420,
    "sha256": "252ad5a20de034934c44179b0d32e5c718a3daada6592fdcb58f5d42a64dc4a0"
  },
  "tests/linux_clocksource_limits_native_cases.py": {
    "bytes": 7785,
    "git_blob": "31d7b1aa89bf70e7b8d0393e1dfc988ed85adfff",
    "mode": 420,
    "sha256": "6e60507f77c0c7bf0d2f334f59b52ddc2c2f63ac8e0df3ff0011c0c516cb753d"
  },
  "tests/test_linux_clocksource_limits_native_cases.py": {
    "bytes": 21416,
    "git_blob": "72b2ba20d8a7bcf7dc8ea188c91c917a71819ef6",
    "mode": 420,
    "sha256": "a3cf9a9a5c48b3654ec1a217592cd5b40c0e8e995c0c244a6d10e0e91e5389b4"
  }
}''')
LIMITS_PRIOR_METHOD_EDITS = json.loads(r'''[
  {
    "old": "    def test_actual_mult_seventh_launcher_branch_preserves_all_source_observations(self):\n        current = (ROOT / CYC_LAUNCHER).read_text()\n",
    "new": "    def test_actual_mult_seventh_launcher_branch_preserves_all_source_observations(self):\n        current = restore_limits_if_current((ROOT / CYC_LAUNCHER).read_text())\n"
  },
  {
    "old": "    def test_actual_mult_make_workflow_inverse_preserves_macro_and_all_prior_jobs(self):\n        make = (ROOT / \"tools/linux_time64_native.mk\").read_text()\n        workflow = (ROOT / \".github/workflows/native-linux-time64-values-v1.yml\").read_text()\n",
    "new": "    def test_actual_mult_make_workflow_inverse_preserves_macro_and_all_prior_jobs(self):\n        make = restore_limits_if_current((ROOT / \"tools/linux_time64_native.mk\").read_text())\n        workflow = restore_limits_if_current((ROOT / \".github/workflows/native-linux-time64-values-v1.yml\").read_text())\n"
  }
]''')
LIMITS_OUTSIDE_EDITS = json.loads(r"""[
  {
    "old": "SCALARS_ENTRY_PINS = {\n  \"tools/run_linux_ktime_scalars_v1_checks.py\": {\n    \"bytes\": 23334,\n    \"sha256\": \"1cf5a3a5ee8e96dca26c2dfc7576c7165957b7222453720bf572ecdb76187781\",\n    \"git_blob\": \"5909e51c018a1f309c1bc9360fe1a348aeb1cf88\",\n    \"mode\": 420\n  },\n  \"tools/linux_time64_native.mk\": {\n    \"bytes\": 12621,\n    \"sha256\": \"4e60e53db73f78e0298bdbaf2e4c665dfc095226986e1f4a6014a9a910d5da91\",\n    \"git_blob\": \"41eaf70a2834f3e83501245d5546092cf6a910f6\",\n    \"mode\": 420\n  },\n  \".github/workflows/native-linux-time64-values-v1.yml\": {\n    \"bytes\": 12420,\n    \"sha256\": \"97ac46dc9f5a613361c20d0a4066e697e0c577a693c312242515678c13a1ba1b\",\n    \"git_blob\": \"4ab29ab5d14545b63c9a17b1aa10bbf8abcba3ef\",\n    \"mode\": 420\n  }\n}",
    "new": "SCALARS_ENTRY_PINS = {\n  \"tools/run_linux_ktime_scalars_v1_checks.py\": {\n    \"bytes\": 23334,\n    \"sha256\": \"1cf5a3a5ee8e96dca26c2dfc7576c7165957b7222453720bf572ecdb76187781\",\n    \"git_blob\": \"5909e51c018a1f309c1bc9360fe1a348aeb1cf88\",\n    \"mode\": 420\n  },\n  \"tools/linux_time64_native.mk\": {\n    \"bytes\": 12893,\n    \"sha256\": \"bb0b6fa16dd1f01fa8465eb774a615eec7b0a7e02c9018cda5e61993cdc230d1\",\n    \"git_blob\": \"458f19c7d0f72888ff33fec4c6e796f2d2b968b5\",\n    \"mode\": 420\n  },\n  \".github/workflows/native-linux-time64-values-v1.yml\": {\n    \"bytes\": 12818,\n    \"sha256\": \"ff6d6e370069d4f2ea45378b795b065a67c76bad91dec08c0a845574053ae127\",\n    \"git_blob\": \"9d6dea383703d08dd8a8fb79150826e2a95bcdf5\",\n    \"mode\": 420\n  }\n}",
    "count": 1
  },
  {
    "old": "CYC_CURRENT_FILES = json.loads(r'''{\n  \"tests/linux_time64_native.py\": {\n    \"bytes\": 51230,\n    \"sha256\": \"3994e6e14dab2faada898ef6fb0fa9ea169de639941593a67b46bc110fca5b3e\",\n    \"git_blob\": \"e47ccca4900b379c3aa1db9daff8083c9db7fddd\",\n    \"mode\": 420\n  },\n  \"tools/run_linux_ktime_leaf_checks.py\": {\n    \"bytes\": 59213,\n    \"sha256\": \"985352954f50b0a017fa4925bf5a540abac79fe2eb054a7a2af33b59907bfb49\",\n    \"git_blob\": \"f50f34015bc672275b8f569d9d9dbf5ae2743110\",\n    \"mode\": 420\n  },\n  \"tools/linux_time64_native.mk\": {\n    \"bytes\": 12621,\n    \"sha256\": \"4e60e53db73f78e0298bdbaf2e4c665dfc095226986e1f4a6014a9a910d5da91\",\n    \"git_blob\": \"41eaf70a2834f3e83501245d5546092cf6a910f6\",\n    \"mode\": 420\n  },\n  \".github/workflows/native-linux-time64-values-v1.yml\": {\n    \"bytes\": 12420,\n    \"sha256\": \"97ac46dc9f5a613361c20d0a4066e697e0c577a693c312242515678c13a1ba1b\",\n    \"git_blob\": \"4ab29ab5d14545b63c9a17b1aa10bbf8abcba3ef\",\n    \"mode\": 420\n  }\n}''')",
    "new": "CYC_CURRENT_FILES = json.loads(r'''{\n  \"tests/linux_time64_native.py\": {\n    \"bytes\": 51627,\n    \"sha256\": \"b83ec244c6160bc4afc949efed4c3456004ba5d3e19495dfb7e10b6a2d507b36\",\n    \"git_blob\": \"c011a66d731cf332c3e1b7f9cd8aef6dc2ee841f\",\n    \"mode\": 420\n  },\n  \"tools/run_linux_ktime_leaf_checks.py\": {\n    \"bytes\": 69825,\n    \"sha256\": \"8b50d229e58d2970205482de9bb46ff49c117764b1c4ee7e3f059bc5873ebe04\",\n    \"git_blob\": \"4cf439e9bc6cb4f37ba9f538e0c1309b048ac1af\",\n    \"mode\": 420\n  },\n  \"tools/linux_time64_native.mk\": {\n    \"bytes\": 12893,\n    \"sha256\": \"bb0b6fa16dd1f01fa8465eb774a615eec7b0a7e02c9018cda5e61993cdc230d1\",\n    \"git_blob\": \"458f19c7d0f72888ff33fec4c6e796f2d2b968b5\",\n    \"mode\": 420\n  },\n  \".github/workflows/native-linux-time64-values-v1.yml\": {\n    \"bytes\": 12818,\n    \"sha256\": \"ff6d6e370069d4f2ea45378b795b065a67c76bad91dec08c0a845574053ae127\",\n    \"git_blob\": \"9d6dea383703d08dd8a8fb79150826e2a95bcdf5\",\n    \"mode\": 420\n  }\n}''')",
    "count": 1
  },
  {
    "old": "MULT_CURRENT_FILES = json.loads(r'''{\n  \"tests/linux_time64_native.py\": {\n    \"bytes\": 51230,\n    \"sha256\": \"3994e6e14dab2faada898ef6fb0fa9ea169de639941593a67b46bc110fca5b3e\",\n    \"git_blob\": \"e47ccca4900b379c3aa1db9daff8083c9db7fddd\",\n    \"mode\": 420\n  },\n  \"tools/run_linux_ktime_leaf_checks.py\": {\n    \"bytes\": 59213,\n    \"sha256\": \"985352954f50b0a017fa4925bf5a540abac79fe2eb054a7a2af33b59907bfb49\",\n    \"git_blob\": \"f50f34015bc672275b8f569d9d9dbf5ae2743110\",\n    \"mode\": 420\n  },\n  \"tools/linux_time64_native.mk\": {\n    \"bytes\": 12621,\n    \"sha256\": \"4e60e53db73f78e0298bdbaf2e4c665dfc095226986e1f4a6014a9a910d5da91\",\n    \"git_blob\": \"41eaf70a2834f3e83501245d5546092cf6a910f6\",\n    \"mode\": 420\n  },\n  \".github/workflows/native-linux-time64-values-v1.yml\": {\n    \"bytes\": 12420,\n    \"sha256\": \"97ac46dc9f5a613361c20d0a4066e697e0c577a693c312242515678c13a1ba1b\",\n    \"git_blob\": \"4ab29ab5d14545b63c9a17b1aa10bbf8abcba3ef\",\n    \"mode\": 420\n  },\n  \"tests/linux_clock_mult_shift_native_cases.py\": {\n    \"bytes\": 6956,\n    \"sha256\": \"3843d52490f0180a1f576a221abcd1f39f24152292fa50f527f9302a9cdfb043\",\n    \"git_blob\": \"e93e3fcb2ca76543e2b88dd9e76d29cf96123da8\",\n    \"mode\": 420\n  },\n  \"tests/test_linux_clock_mult_shift_native_cases.py\": {\n    \"bytes\": 15759,\n    \"sha256\": \"366573c991e0e07298784ba1c46cf6f228b785021b870d58b686ca3da2e3eeef\",\n    \"git_blob\": \"8c89dbb1cdfd10fdb1663d0450840920fb907dcb\",\n    \"mode\": 420\n  },\n  \"docs/native-linux-clock-mult-shift-v1-integration.md\": {\n    \"bytes\": 7035,\n    \"sha256\": \"7437e81957ec831b6721f93ff43c08a0e54e0caba3ff561e145d71f34ae2b288\",\n    \"git_blob\": \"56ae197dad2e9da6ed0775f909535c38ae403714\",\n    \"mode\": 420\n  }\n}''')",
    "new": "MULT_CURRENT_FILES = json.loads(r'''{\n  \"tests/linux_time64_native.py\": {\n    \"bytes\": 51627,\n    \"sha256\": \"b83ec244c6160bc4afc949efed4c3456004ba5d3e19495dfb7e10b6a2d507b36\",\n    \"git_blob\": \"c011a66d731cf332c3e1b7f9cd8aef6dc2ee841f\",\n    \"mode\": 420\n  },\n  \"tools/run_linux_ktime_leaf_checks.py\": {\n    \"bytes\": 69825,\n    \"sha256\": \"8b50d229e58d2970205482de9bb46ff49c117764b1c4ee7e3f059bc5873ebe04\",\n    \"git_blob\": \"4cf439e9bc6cb4f37ba9f538e0c1309b048ac1af\",\n    \"mode\": 420\n  },\n  \"tools/linux_time64_native.mk\": {\n    \"bytes\": 12893,\n    \"sha256\": \"bb0b6fa16dd1f01fa8465eb774a615eec7b0a7e02c9018cda5e61993cdc230d1\",\n    \"git_blob\": \"458f19c7d0f72888ff33fec4c6e796f2d2b968b5\",\n    \"mode\": 420\n  },\n  \".github/workflows/native-linux-time64-values-v1.yml\": {\n    \"bytes\": 12818,\n    \"sha256\": \"ff6d6e370069d4f2ea45378b795b065a67c76bad91dec08c0a845574053ae127\",\n    \"git_blob\": \"9d6dea383703d08dd8a8fb79150826e2a95bcdf5\",\n    \"mode\": 420\n  },\n  \"tests/linux_clock_mult_shift_native_cases.py\": {\n    \"bytes\": 6956,\n    \"sha256\": \"3843d52490f0180a1f576a221abcd1f39f24152292fa50f527f9302a9cdfb043\",\n    \"git_blob\": \"e93e3fcb2ca76543e2b88dd9e76d29cf96123da8\",\n    \"mode\": 420\n  },\n  \"tests/test_linux_clock_mult_shift_native_cases.py\": {\n    \"bytes\": 15759,\n    \"sha256\": \"366573c991e0e07298784ba1c46cf6f228b785021b870d58b686ca3da2e3eeef\",\n    \"git_blob\": \"8c89dbb1cdfd10fdb1663d0450840920fb907dcb\",\n    \"mode\": 420\n  },\n  \"docs/native-linux-clock-mult-shift-v1-integration.md\": {\n    \"bytes\": 7035,\n    \"sha256\": \"7437e81957ec831b6721f93ff43c08a0e54e0caba3ff561e145d71f34ae2b288\",\n    \"git_blob\": \"56ae197dad2e9da6ed0775f909535c38ae403714\",\n    \"mode\": 420\n  }\n}''')",
    "count": 1
  },
  {
    "old": "def restore_mult_if_current(source):\n    actual = static.git_blob(source.encode())",
    "new": "def restore_mult_if_current(source):\n    source = restore_limits_if_current(source)\n    actual = static.git_blob(source.encode())",
    "count": 1
  },
  {
    "old": "class MultShiftIntegrationControls(unittest.TestCase):\n    @classmethod\n    def setUpClass(cls):\n        cls.current = (ROOT / \"tests/linux_time64_native.py\").read_text()",
    "new": "class MultShiftIntegrationControls(unittest.TestCase):\n    @classmethod\n    def setUpClass(cls):\n        cls.current = restore_limits_if_current((ROOT / \"tests/linux_time64_native.py\").read_text())",
    "count": 1
  },
  {
    "old": "    def test_actual_mult_seventh_launcher_branch_preserves_all_source_observations(self):\n        current = (ROOT / CYC_LAUNCHER).read_text()\n",
    "new": "    def test_actual_mult_seventh_launcher_branch_preserves_all_source_observations(self):\n        current = restore_limits_if_current((ROOT / CYC_LAUNCHER).read_text())\n",
    "count": 1
  },
  {
    "old": "    def test_actual_mult_make_workflow_inverse_preserves_macro_and_all_prior_jobs(self):\n        make = (ROOT / \"tools/linux_time64_native.mk\").read_text()\n        workflow = (ROOT / \".github/workflows/native-linux-time64-values-v1.yml\").read_text()\n",
    "new": "    def test_actual_mult_make_workflow_inverse_preserves_macro_and_all_prior_jobs(self):\n        make = restore_limits_if_current((ROOT / \"tools/linux_time64_native.mk\").read_text())\n        workflow = restore_limits_if_current((ROOT / \".github/workflows/native-linux-time64-values-v1.yml\").read_text())\n",
    "count": 1
  },
  {
    "old": "    before = mult_snapshot()\n",
    "new": "    before = limits_snapshot()\n",
    "count": 1
  },
  {
    "old": "    after = mult_snapshot()\n",
    "new": "    after = limits_snapshot()\n",
    "count": 1
  },
  {
    "old": "    suite = unittest.TestSuite((historical, added, clock, cyc, adapter, mult, mult_adapter))\n    assert suite.countTestCases() == 118\n",
    "new": "    limits = unittest.defaultTestLoader.loadTestsFromTestCase(LimitsIntegrationControls)\n    assert limits.countTestCases() == 12\n    suite = unittest.TestSuite((historical, added, clock, cyc, adapter, mult, mult_adapter, limits))\n    assert suite.countTestCases() == 130\n",
    "count": 1
  },
  {
    "old": "    static.write_json(OUTPUT / \"report.json\", report)\n",
    "new": "    report.update({\n        \"source_revision\": \"clocksource-limits-native-integration-source-r1\",\n        \"current_native_git\": LIMITS_NATIVE_GIT, \"current_launcher_git\": LIMITS_LAUNCHER_GIT,\n        \"current_static_git\": THREE_STATIC_GIT,\n        \"retained_prior_shared_methods\": 90, \"retained_prior_shared_methods_whole\": 88,\n        \"prior_shared_methods_extended_by_explicit_parent_restoration\": 2,\n        \"retained_adapter_methods\": 28, \"new_limits_integration_controls\": 12,\n        \"limits_original_source26_reexecuted\": False,\n        \"limits_independent_adapter14_reexecuted\": False,\n        \"limits_independent_adapter14_report\": \"c50808a1593b0404fe136fdd30e1251a0584a2e8\",\n        \"limits_independent_adapter14_original_records\": \"6a7d4362e8e787507feded809bf15a680632b935\",\n        \"limits_corpus_vectors\": 4910 if result.wasSuccessful() else None,\n        \"limits_synthetic_observer\": LIMITS_SYNTHETIC_EVIDENCE,\n        \"limits_actual_native_calls\": 0, \"limits_native_plan_calls\": 39280,\n        \"limits_native_plan_journal_events\": 78560,\n        \"limits_native_plan_alignments\": list(range(8)),\n        \"limits_native_plan_mutable_view_calls\": 37344,\n        \"limits_native_plan_scalar_repetitions_without_alignment_credit\": 1936,\n        \"limits_native_plan_complete_root_span_bytes\": 3119216,\n        \"limits_source_pins\": LIMITS_SOURCE_PINS,\n        \"limits_prior_control_parent\": LIMITS_CONTROL_PARENT_GIT,\n        \"current_candidate_control_scope\": (\n            \"Previous 118 controls retained: 88 whole shared methods, two explicit full-parent \"\n            \"Make/launcher restorations, and 28 unchanged earlier adapter methods. \"\n            \"Twelve new current limits checks include 39280 synthetic observations; \"\n            \"1936 scalar repetitions give no memory-alignment credit. Zero native calls.\"),\n        \"source_scope\": (\n            \"Explicit 196-path union of prior 163 controls, original 28 limits sources, three frozen \"\n            \"limits adapter/model files,new integration doc and two full parent fixtures. \"\n            \"No complete native/launcher import; named pure functions and independent models only. \"\n            \"Original limits 26 and independent adapter 14 are not rerun; future native closure is separate.\"),\n    })\n    static.write_json(OUTPUT / \"report.json\", report)\n",
    "count": 1
  }
]""")


def restore_limits_text(source, edits, current_git, parent_git):
    """Accept only exact complete current/parent bytes, and prove every inverse."""
    actual = static.git_blob(source.encode())
    if actual == parent_git:
        return source
    assert actual == current_git
    for edit in reversed(edits):
        assert source.count(edit["new"]) == edit.get("count", 1)
        source = source.replace(edit["new"], edit["old"])
    assert static.git_blob(source.encode()) == parent_git
    return source


def restore_limits_if_current(source):
    source = restore_clockevent_if_current(source)
    actual = static.git_blob(source.encode())
    for current, parent, edits in (
        (LIMITS_NATIVE_GIT, MULT_NATIVE_GIT, LIMITS_NATIVE_EDITS),
        (LIMITS_LAUNCHER_GIT, MULT_LAUNCHER_GIT, LIMITS_LAUNCHER_EDITS),
        (LIMITS_MAKE_GIT, MULT_MAKE_GIT, LIMITS_MAKE_EDITS),
        (LIMITS_WORKFLOW_GIT, MULT_WORKFLOW_GIT, LIMITS_WORKFLOW_EDITS),
    ):
        if actual == current:
            return restore_limits_text(source, edits, current, parent)
    return source


def limits_inputs():
    return sorted(set(mult_inputs()) | {ROOT / name for name in LIMITS_SOURCE_PINS}
                  | {ROOT / name for name in LIMITS_CURRENT_FILES}
                  | {ROOT / LIMITS_CONTROL_PARENT, ROOT / LIMITS_LAUNCHER_PARENT})


def limits_snapshot():
    result = {}
    for path in limits_inputs():
        assert path.resolve() == path and path.is_file() and not path.is_symlink()
        raw = path.read_bytes()
        result[path.relative_to(ROOT).as_posix()] = {
            "bytes": len(raw), "sha256": static.sha(raw),
            "git_blob": static.git_blob(raw), "mode": stat.S_IMODE(path.stat().st_mode)}
    return result


def limits_prior_methods(source):
    wanted = {"StaticAdmissionControls", "ThreeLeafIntegrationControls",
              "ClocksourceIntegrationControls", "Cyc2nsIntegrationControls",
              "MultShiftIntegrationControls"}
    lines, result = source.splitlines(keepends=True), {}
    for node in ast.parse(source).body:
        if isinstance(node, ast.ClassDef) and node.name in wanted:
            for child in node.body:
                if isinstance(child, ast.FunctionDef) and child.name.startswith("test_"):
                    result[(node.name, child.name)] = "".join(lines[child.lineno - 1:child.end_lineno])
    assert len(result) == 90
    return result


def limits_data_branch(source, root, subject):
    whole = ast.parse(complete_block(source, "source_paths")).body[0]
    expected = ast.parse('if subject["name"] == "clocksource_limits":\n'
                         '    paths.update(subject["cases"].author_data_paths(ROOT, component=subject["name"]))\n').body[0]
    nodes = [node for node in whole.body
             if isinstance(node, ast.If) and ast.dump(node) == ast.dump(expected)]
    assert len(nodes) == 1
    namespace = {"ROOT": root, "subject": subject, "paths": set()}
    exec(compile(ast.Module(body=nodes, type_ignores=[]),
                 "exact-limits-data-insertion.pure-control", "exec"), namespace)
    return namespace["paths"]


def limits_observation(case, alignment, functions, subject):
    result, expected = subject["cases"].expected(case)
    roots = []
    for index, value in enumerate(case["args"]):
        if isinstance(value, int):
            continue
        prefix = functions["guard"](index, 0, 32 + alignment)
        suffix = functions["guard"](index, 1, 32)
        base = 0x400000 + index * 0x10000
        roots.append({"index": index, "allocation_address": base,
                      "address": base + len(prefix),
                      "before_hex": (prefix + bytes(value) + suffix).hex(),
                      "after_hex": (prefix + bytes(expected[index]) + suffix).hex()})
    return {"id": case["id"], "entry": case["entry"], "alignment": alignment,
            "result": result, "arguments": functions["encoded_arguments"](case["args"]),
            "roots": roots}


def limits_model_journal(subject, functions, rows):
    path = OUTPUT / "limits-synthetic-observations.jsonl"
    per_entry = {name: 0 for name in LIMITS_EXPORTS}
    records = spans = scalar_repetitions = view_calls = successes = refusals = 0
    with path.open("x", encoding="utf-8") as stream:
        for alignment in functions["campaign_alignments"](subject):
            for case in rows:
                observation = limits_observation(case, alignment, functions, subject)
                span = functions["validate_observation"](case, alignment, observation, subject)
                spans += span
                records += 1
                per_entry[case["entry"]] += 1
                if case["output_index"] is None:
                    assert observation["roots"] == [] and span == 0
                    scalar_repetitions += 1
                else:
                    assert case["entry"] == LIMITS_EXPORTS[2]
                    view_calls += 1
                    if observation["result"] == 0:
                        successes += 1
                    else:
                        assert observation["result"] == (1 << 64) - 22
                        assert all(root["before_hex"] == root["after_hex"] for root in observation["roots"])
                        refusals += 1
                stream.write(json.dumps(observation, sort_keys=True) + "\n")
    assert records == 39280 and per_entry == dict(zip(LIMITS_EXPORTS, (264, 1672, 37344)))
    assert scalar_repetitions == 1936 and view_calls == successes + refusals == 37344
    assert spans == 3119216
    raw = path.read_bytes()
    result = {"path": str(path), "bytes": len(raw), "sha256": static.sha(raw),
              "git_blob": static.git_blob(raw), "mode": stat.S_IMODE(path.stat().st_mode),
              "rows": records, "complete_synthetic_root_span_bytes": spans,
              "per_entry": per_entry, "scalar_repetitions_without_alignment_credit": scalar_repetitions,
              "mutable_view_observations": view_calls, "view_successes": successes,
              "view_refusals": refusals,
              "scope": "Independent wide-integer/full-byte model with synthetic roots only; zero native calls"}
    LIMITS_SYNTHETIC_EVIDENCE.update(result)
    return result


class LimitsIntegrationControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.current = restore_clockevent_if_current((ROOT / "tests/linux_time64_native.py").read_text())
        assert static.git_blob(cls.current.encode()) == LIMITS_NATIVE_GIT
        cls.ancestor = restore_limits_text(cls.current, LIMITS_NATIVE_EDITS,
                                          LIMITS_NATIVE_GIT, MULT_NATIVE_GIT)
        cls.helper = (ROOT / "tests/linux_time64_native_static.py").read_bytes()
        assert static.git_blob(cls.helper) == THREE_STATIC_GIT
        cls.functions = pure_clock_functions(cls.current, ROOT)
        cls.subject = cls.functions["component"](LIMITS_COMPONENT)
        cls.rows = cls.functions["validate_cases"](cls.subject)

    def test_limits_full_inverse_and_all_ninety_prior_methods(self):
        parent = (ROOT / LIMITS_CONTROL_PARENT).read_text()
        self.assertEqual(static.git_blob(parent.encode()), LIMITS_CONTROL_PARENT_GIT)
        current = restore_clockevent_control_text(Path(__file__).read_text())
        prior, actual = limits_prior_methods(parent), limits_prior_methods(current)
        self.assertEqual(set(prior), set(actual))
        self.assertEqual(sum(prior[key] == actual[key] for key in prior), 88)
        for edit in reversed(LIMITS_PRIOR_METHOD_EDITS):
            self.assertEqual(current.count(edit["new"]), 1)
            current = current.replace(edit["new"], edit["old"], 1)
        self.assertEqual(limits_prior_methods(current), prior)
        current = restore_clockevent_control_text(Path(__file__).read_text())
        start = current.index(LIMITS_BLOCK_START)
        end = current.index(LIMITS_BLOCK_END, start) + len(LIMITS_BLOCK_END)
        restored = current[:start] + current[end:]
        for edit in reversed(LIMITS_OUTSIDE_EDITS):
            self.assertEqual(restored.count(edit["new"]), edit.get("count", 1))
            restored = restored.replace(edit["new"], edit["old"])
        self.assertEqual(restored, parent)
        self.assertEqual(static.git_blob(self.ancestor.encode()), MULT_NATIVE_GIT)
        for edit in LIMITS_NATIVE_EDITS:
            with self.assertRaises(AssertionError):
                restore_limits_text(self.current.replace(edit["new"], edit["new"] + " ", 1),
                                    LIMITS_NATIVE_EDITS, LIMITS_NATIVE_GIT, MULT_NATIVE_GIT)
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])

    def test_actual_limits_registry_and_all_fifteen_prior_alignment_policies(self):
        old = literal_assignment(self.ancestor, "COMPONENTS")
        corpora = literal_assignment(self.ancestor, "CORPUS_MODULES")
        self.assertEqual(len(old), 15)
        self.assertEqual(literal_assignment(self.current, "COMPONENTS"),
                         old | {LIMITS_COMPONENT: "linux_clocksource_limits_v1"})
        self.assertEqual(literal_assignment(self.current, "CORPUS_MODULES"),
                         corpora | {LIMITS_COMPONENT: ("linux_clocksource_limits_native_cases",
                                                       "linux_clocksource_limits_native_cases")})
        self.assertIs(self.subject["cases"], self.subject["reference"])
        self.assertEqual(self.subject["cases"].__name__, "linux_clocksource_limits_native_cases")
        self.assertEqual(tuple(self.subject["reference"].EXPORTS), LIMITS_EXPORTS)
        previous = pure_clock_functions(self.ancestor, ROOT)
        for name in old:
            for codes in ([1], [1,1,1,1,1,1], [6,7], [1,7], [1,1,1,1,7]):
                sample = {"name": name, "exports": [{"parameter_codes": codes}]}
                self.assertEqual(self.functions["campaign_alignments"](sample),
                                 previous["campaign_alignments"](sample))
        self.assertEqual(self.functions["campaign_alignments"](self.subject), tuple(range(8)))
        self.assertEqual(literal_assignment(self.current, "ALIGNMENTS"), (0,1))

    def test_actual_limits_three_exact_records_and_unchanged_u64_admission(self):
        contract = self.subject["contract"]
        records = [[LIMITS_EXPORTS[0], 2, [1], 1, 8, 1, 0, 1],
                   [LIMITS_EXPORTS[1], 2, [1], 1, 8, 1, 0, 1],
                   [LIMITS_EXPORTS[2], 2, [1,1,1,1,7], 1, 12, 6, 0, 1]]
        self.assertEqual(self.functions["expected_records"](self.subject), records)
        self.assertEqual(static.expected_records(contract), records)
        self.assertEqual(static.composition(contract), {
            "roles": ["time64"], "exports": list(LIMITS_EXPORTS), "objects": 1,
            "records": 3, "relocations": 0, "export_count": 3, "metadata_bytes": 992})
        self.assertEqual(contract["output"]["layout"], [
            {"bytes": 8, "name": "max_nsecs", "offset": 0},
            {"bytes": 8, "name": "max_cycles", "offset": 8}])
        variants = []
        for key, value in (("profile", "other"), ("imports", ["foreign"]),
                           ("import_count", 1), ("export_count", 4)):
            bad = copy.deepcopy(contract); bad[key] = value; variants.append(bad)
        for index, key, value in ((2,"scalar_register_words",7), (2,"metadata_contract",0),
                                  (2,"parameter_codes",[6,6,6,7]), (2,"effect_mask",-1)):
            bad = copy.deepcopy(contract); bad["exports"][index][key] = value; variants.append(bad)
        for index in range(3):
            bad = copy.deepcopy(contract)
            bad["exports"][index].update(result="bool", result_code=5, canonical_result_values=[0,1])
            variants.append(bad)
        for bad in variants:
            with self.assertRaises(AssertionError):
                static.composition(bad)
        self.assertEqual(static.git_blob(self.helper), THREE_STATIC_GIT)

    def test_actual_limits_sixteen_pins_and_component_scoped_ast_insertion(self):
        import linux_clocksource_limits_native_cases as adapter
        body = complete_block(self.current, "source_paths")
        insertion = ('    if subject["name"] == "clocksource_limits":\n'
                     '        paths.update(subject["cases"].author_data_paths(ROOT, component=subject["name"]))\n')
        self.assertEqual(body.count(insertion), 1)
        self.assertLess(body.index(insertion), body.index("    pending = list(paths)"))
        self.assertEqual(body.replace(insertion, "", 1), complete_block(self.ancestor, "source_paths"))
        self.assertEqual(limits_data_branch(self.current, ROOT, self.subject),
                         {ROOT / pin["path"] for pin in adapter.AUTHOR_DATA_PINS})
        self.assertEqual(len(adapter.AUTHOR_DATA_PINS), 16)
        class ForbiddenCases:
            def author_data_paths(self, *args, **kwargs):
                raise AssertionError("unrelated component must not read limits data")
        for name in literal_assignment(self.ancestor, "COMPONENTS"):
            self.assertEqual(limits_data_branch(self.current, object(),
                                              {"name": name, "cases": ForbiddenCases()}), set())
        lock_name = "compatibility/native-linux-clocksource-limits-v1-linux-source-lock.json"
        lock = json.loads((ROOT / lock_name).read_bytes())
        self.assertEqual(len(lock["files"]), 11)
        linux_paths = {row["local_path"] for row in lock["files"]}
        self.assertEqual(linux_paths, {pin["path"] for pin in adapter.AUTHOR_DATA_PINS
                                      if pin["path"].startswith("tests/linux_reference/")})
        self.assertEqual(self.functions["locked_linux_paths"](self.subject),
                         {ROOT / lock_name} | {ROOT / name for name in linux_paths})

    def test_actual_limits_4910_rows_and_mixed_scalar_view_synthetic_journal(self):
        self.assertEqual(len(self.rows), 4910)
        self.assertEqual({name: sum(row["entry"] == name for row in self.rows)
                          for name in LIMITS_EXPORTS}, dict(zip(LIMITS_EXPORTS, (33,209,4668))))
        result = limits_model_journal(self.subject, self.functions, self.rows)
        self.assertEqual(result["rows"], 39280)
        self.assertEqual(result["complete_synthetic_root_span_bytes"], 3119216)
        self.assertEqual(result["scalar_repetitions_without_alignment_credit"], 1936)
        self.assertEqual(result["mutable_view_observations"], 37344)
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])

    def test_actual_limits_full_u64_scalar_data_two_outputs_and_raw_arguments(self):
        mask = (1 << 64) - 1
        scalar = {"id":"raw-data", "entry":LIMITS_EXPORTS[1], "output_index":None, "args":[mask]}
        result, after = self.subject["cases"].expected(scalar)
        self.assertEqual(result, 16140901064495857661)
        self.assertEqual(after, scalar["args"])
        for alignment in range(8):
            good = limits_observation(scalar, alignment, self.functions, self.subject)
            self.assertEqual(self.functions["validate_observation"](
                scalar, alignment, good, self.subject), 0)
            for wrong in (result - (1 << 64), mask - 21, False, float(result)):
                with self.assertRaises(AssertionError):
                    self.functions["validate_observation"](
                        scalar, alignment, dict(good, result=wrong), self.subject)
        case = {"id":"both-full-words", "entry":LIMITS_EXPORTS[2], "output_index":4,
                "args":[(1<<63)|1, (1<<32), (1<<63), mask, bytearray(b"\xa5"*16)]}
        status, after = self.subject["cases"].expected(case)
        self.assertEqual(status, 0)
        self.assertEqual(bytes(after[4]), ((1<<63)-1).to_bytes(8,"little") + mask.to_bytes(8,"little"))
        for alignment in range(8):
            good = limits_observation(case, alignment, self.functions, self.subject)
            self.assertEqual(self.functions["validate_observation"](case, alignment, good, self.subject),
                             80 + alignment)
            for index in range(4):
                words = list(case["args"]); words[index] &= (1<<32)-1
                changed = dict(good, arguments=self.functions["encoded_arguments"](words))
                with self.assertRaises(AssertionError):
                    self.functions["validate_observation"](case, alignment, changed, self.subject)
            for wrong in (-1, mask, (1<<63)-1, False):
                with self.assertRaises(AssertionError):
                    self.functions["validate_observation"](
                        case, alignment, dict(good, result=wrong), self.subject)
        for length, words in ((0,(100,1,11,mask)), (15,(100,1,11,mask)),
                               (16,(1,64,0,mask)), (16,(0,0,0,mask)), (17,(100,1,11,mask))):
            rejected = {"id":"refused-root", "entry":LIMITS_EXPORTS[2], "output_index":4,
                        "args":[*words, bytearray(b"\x5a"*length)]}
            status, after = self.subject["cases"].expected(rejected)
            self.assertEqual(status, mask - 21)
            self.assertEqual(after, rejected["args"])

    def test_actual_limits_observer_refuses_either_field_guard_shape_and_scalar_roots(self):
        mask = (1<<64)-1
        for length, words in ((0,(1,0,0,mask)), (15,(1,0,0,mask)),
                              (16,(1,0,0,mask)), (16,(0,0,0,mask)), (17,(1,0,0,mask))):
            case = {"id":"limits-geometry", "entry":LIMITS_EXPORTS[2], "output_index":4,
                    "args":[*words, bytearray(b"\x96"*length)]}
            for alignment in range(8):
                good = limits_observation(case, alignment, self.functions, self.subject)
                self.functions["validate_observation"](case, alignment, good, self.subject)
                root = good["roots"][0]
                initial, after = bytes.fromhex(root["before_hex"]), bytes.fromhex(root["after_hex"])
                variants = []
                for position in {0,31+alignment,len(after)-1,
                                 min(32+alignment,len(after)-1),
                                 min(40+alignment,len(after)-1),
                                 min(47+alignment,len(after)-1)}:
                    bad = bytearray(after); bad[position] ^= 1
                    variants.append(dict(root, after_hex=bad.hex()))
                bad = bytearray(initial); bad[-1] ^= 1
                variants.extend((dict(root, before_hex=bad.hex()), dict(root,index=3),
                                 dict(root,address=root["address"]+1),
                                 dict(root,allocation_address=-1),
                                 dict(root,address=(1<<64)+root["address"])))
                for changed in variants:
                    with self.assertRaises(AssertionError):
                        self.functions["validate_observation"](
                            case, alignment, dict(good, roots=[changed]), self.subject)
                for changed in (dict(good,roots=[]), dict(good,roots=[root,root]),
                                dict(good,alignment=(alignment+1)%8)):
                    with self.assertRaises(AssertionError):
                        self.functions["validate_observation"](case,alignment,changed,self.subject)
        for entry, value in ((LIMITS_EXPORTS[0],mask), (LIMITS_EXPORTS[1],mask)):
            scalar = {"id":"scalar-no-root", "entry":entry, "output_index":None, "args":[value]}
            good = limits_observation(scalar,7,self.functions,self.subject)
            self.assertEqual(good["roots"], [])
            with self.assertRaises(AssertionError):
                self.functions["validate_observation"](scalar,7,dict(good,roots=[{"index":0}]),self.subject)
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])

    def test_actual_limits_all_machine_functions_and_six_word_marshal_are_unchanged(self):
        old_nodes = [node for node in ast.parse(self.ancestor).body
                     if isinstance(node,(ast.FunctionDef,ast.ClassDef))]
        for node in old_nodes:
            if node.name not in {"source_paths","campaign_alignments"}:
                self.assertEqual(complete_block(self.current,node.name),
                                 complete_block(self.ancestor,node.name),node.name)
        self.assertEqual(len(old_nodes), len([node for node in ast.parse(self.current).body
                                             if isinstance(node,(ast.FunctionDef,ast.ClassDef))]))
        for name in ("run_host","verify_host","loaded_exports","GuardedRoot","validate_observation",
                     "inspect_object","text_binding","measure_stack","build","verify_build"):
            self.assertEqual(complete_block(self.current,name),complete_block(self.ancestor,name))
        self.assertEqual([sum(2 if code in (6,7) else 1 for code in row["parameter_codes"])
                          for row in self.subject["exports"]], [1,1,6])
        self.assertEqual([[i for i,code in enumerate(row["parameter_codes"]) if code in (6,7)]
                          for row in self.subject["exports"]], [[],[],[4]])
        self.assertIn("function.restype = ctypes.c_uint64",complete_block(self.current,"loaded_exports"))
        self.assertNotIn("ctypes.c_bool",self.current)
        self.assertEqual(check_gnu_link_command_contract(self.helper.decode())["recorded_argument_count"],10)

    def test_actual_limits_eighth_launcher_branch_collects_all_original_lists(self):
        current = restore_clockevent_if_current((ROOT / CYC_LAUNCHER).read_text())
        parent = restore_limits_text(current, LIMITS_LAUNCHER_EDITS,
                                     LIMITS_LAUNCHER_GIT, MULT_LAUNCHER_GIT)
        self.assertEqual(parent, (ROOT / LIMITS_LAUNCHER_PARENT).read_text())
        old, new = literal_assignment(parent,"COMPONENTS"), literal_assignment(current,"COMPONENTS")
        self.assertEqual({name:new[name] for name in old}, old)
        self.assertEqual(set(new)-set(old), {LIMITS_COMPONENT})
        config = new[LIMITS_COMPONENT]
        self.assertEqual(config["tests"], [
            ["tests/test_author_linux_clocksource_limits_v1.py","ClocksourceLimitsAuthorControls",10],
            ["tests/test_linux_clocksource_limits_v1.py","ClocksourceLimitsControls",16]])
        self.assertEqual((config["expected_tests"],config["expected_vectors"]),(26,4910))
        self.assertEqual(config["evidence_env"],"HEPTA_CLOCK_LIMITS_CONTROL_WORK")
        self.assertEqual(config["evidence_kind"],"limits_globals")
        self.assertEqual(config["source_commit"],"4ef759d77e60c8cca551a38a84182d50e715d5a6")
        self.assertEqual(set(config["input_paths"]),set(LIMITS_SOURCE_PINS))
        old_pins,new_pins=literal_assignment(parent,"SOURCE_PIN_TABLE"),literal_assignment(current,"SOURCE_PIN_TABLE")
        self.assertEqual({name:new_pins[name] for name in old_pins},old_pins)
        self.assertEqual(len(new_pins),131)
        self.assertEqual(sum(row["expected_tests"] for row in new.values()),146)
        self.assertEqual(sum(row["expected_vectors"] for row in new.values()),65272)
        for name in ("under","identity","emit_json","require_root_output","read_inputs","inventory",
                     "copy_stage","exact_tests","mult_shift_evidence","main"):
            self.assertEqual(complete_block(current,name),complete_block(parent,name))
        body=complete_block(current,"run_controls")
        for edit in reversed(LIMITS_LAUNCHER_EDITS):
            if edit["new"] in body:
                body=body.replace(edit["new"],edit["old"],1)
        self.assertEqual(body,complete_block(parent,"run_controls"))
        collector=ast.parse(complete_block(current,"limits_evidence")).body[0]
        namespace={}
        exec(compile(ast.Module(body=[collector],type_ignores=[]),
                     "limits-original-list-collection.pure-control","exec"),namespace)
        wide=[{"word":(1<<64)-1,"full_hex":"feffffffffffffff0000000000000000"}]
        keys=("CORPUS_OBSERVATIONS","GOLDEN_OBSERVATIONS","MUTANT_OBSERVATIONS",
              "DIVIDER_OBSERVATIONS","PROPERTY_OBSERVATIONS","PARSER_OBSERVATIONS","MODEL_WITNESSES")
        model={key:copy.deepcopy(wide) for key in keys}
        refusal=[{"error":"preserved original refusal","wide":(1<<64)-1}]
        spaces={config["tests"][-1][0]:model,config["tests"][0][0]:{"SOURCE_REFUSALS":refusal}}
        class OriginalCounter:
            COUNTERS={"calls":4910,"instructions":(1<<64)-1}
        vectors,evidence,counters=namespace["limits_evidence"](spaces,config,OriginalCounter)
        self.assertEqual(vectors,wide)
        for key in ("goldens","mutants","divider","properties","parser","wrong_models"):
            self.assertEqual(evidence[key],wide)
        self.assertEqual(evidence["source_refusals"],refusal)
        self.assertEqual(counters,OriginalCounter.COUNTERS)
        self.assertIsNot(counters,OriginalCounter.COUNTERS)
        self.assertEqual(model,{key:wide for key in keys})

    def test_actual_limits_launcher_stages_exact_28_inputs_and_refuses_drift(self):
        current=(ROOT/CYC_LAUNCHER).read_text()
        config=literal_assignment(current,"COMPONENTS")[LIMITS_COMPONENT]
        pins={name:literal_assignment(current,"SOURCE_PIN_TABLE")[name] for name in config["input_paths"]}
        self.assertEqual(pins,LIMITS_SOURCE_PINS)
        functions=pure_leaf_entry_filesystem(current)
        with tempfile.TemporaryDirectory(prefix="limits-entry-",dir=OUTPUT) as folder:
            base=Path(folder).resolve()
            before,buffers=functions["read_inputs"](ROOT,pins)
            stage=base/"HeptaKernel"
            staged=functions["copy_stage"](ROOT,stage,before,buffers,pins)
            self.assertEqual(functions["inventory"](stage,pins),set(pins))
            self.assertEqual({name:{key:row[key] for key in ("bytes","sha256","git_blob","mode")}
                              for name,row in staged.items()},pins)
            for path,class_name,count in config["tests"]:
                self.assertEqual(len(functions["exact_tests"](buffers[path],class_name,count)),count)
            victim=stage/"src/linux_clocksource_limits_v1.hepta"
            raw=victim.read_bytes();victim.write_bytes(raw+b"\n")
            with self.assertRaises(ValueError):
                functions["read_inputs"](stage,pins)
            victim.write_bytes(raw);victim.chmod(0o600)
            with self.assertRaises(ValueError):
                functions["read_inputs"](stage,pins)
            victim.chmod(0o644)
            extra=stage/"undeclared";extra.write_bytes(b"x")
            with self.assertRaises(ValueError):
                functions["inventory"](stage,pins)
            extra.unlink()
            self.assertEqual(set(functions["read_inputs"](stage,pins)[0]),set(pins))
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])

    def test_actual_limits_make_workflow_inverse_and_all_trigger_paths(self):
        make=restore_clockevent_if_current((ROOT/"tools/linux_time64_native.mk").read_text())
        workflow=restore_clockevent_if_current((ROOT/".github/workflows/native-linux-time64-values-v1.yml").read_text())
        previous_make=restore_limits_text(make,LIMITS_MAKE_EDITS,LIMITS_MAKE_GIT,MULT_MAKE_GIT)
        previous_workflow=restore_limits_text(workflow,LIMITS_WORKFLOW_EDITS,LIMITS_WORKFLOW_GIT,MULT_WORKFLOW_GIT)
        recipe=('test-linux-time64-clocksource_limits-source:\n'
                '\t$(call time64_alias_logged,clocksource-limits-source,tools/run_linux_ktime_leaf_checks.py'
                ' --component clocksource_limits --output "$(TIME64_NATIVE_WORK)/clocksource-limits-source")\n')
        self.assertEqual(make.count(recipe),1)
        self.assertEqual(make[make.index("build-linux-time64-native:\n"):],
                         previous_make[previous_make.index("build-linux-time64-native:\n"):])
        self.assertEqual(make[make.index("define time64_alias_logged\n"):make.index("\nendef")],
                         previous_make[previous_make.index("define time64_alias_logged\n"):previous_make.index("\nendef")])
        additions={"tests/linux_reference/clocksource_limits_locked/**",
                   "tests/fixtures/linux_clocksource_limits_v1/**",
                   "tests/fixtures/linux_clocksource_limits_native_integration/**"}
        for event in ("push","pull_request"):
            current=clock_workflow_patterns(workflow,event)
            before=clock_workflow_patterns(previous_workflow,event)
            self.assertEqual([name for name in current if name not in additions],before)
            self.assertTrue(additions<=set(current))
            for relative in {path.relative_to(ROOT).as_posix() for path in limits_inputs()}:
                self.assertTrue(any(github_path_pattern(relative,pattern) for pattern in current),
                                (event,relative))
        self.assertEqual(workflow.count(", clocksource_limits]"),1)
        self.assertEqual(workflow[workflow.index("\npermissions:\n"):].replace(
            ", clocksource_limits]","]",1),previous_workflow[previous_workflow.index("\npermissions:\n"):])
        self.assertEqual(ACTUAL_EXECUTION_EVENTS,[])

    def test_actual_limits_exact_sources_adapter_routing_and_full_case_preservation(self):
        for relative,pin in {**LIMITS_SOURCE_PINS,**LIMITS_CURRENT_FILES}.items():
            path=ROOT/relative
            self.assertTrue(path.resolve()==path and path.is_file() and not path.is_symlink())
            raw=path.read_bytes()
            self.assertEqual({"bytes":len(raw),"sha256":static.sha(raw),"git_blob":static.git_blob(raw),
                              "mode":stat.S_IMODE(path.stat().st_mode)},pin,relative)
        self.assertEqual(static.git_blob((ROOT/LIMITS_CONTROL_PARENT).read_bytes()),LIMITS_CONTROL_PARENT_GIT)
        self.assertEqual(static.git_blob((ROOT/LIMITS_LAUNCHER_PARENT).read_bytes()),MULT_LAUNCHER_GIT)
        self.assertEqual(len(mult_inputs()),163)
        self.assertEqual(len(limits_inputs()),196)
        import linux_clocksource_limits_v1_cases as original_cases
        import linux_clocksource_limits_v1_reference as original_reference
        original=list(original_cases.selected_cases())
        self.assertEqual(len(original),len(self.rows))
        for initial,row in zip(original,self.rows):
            self.assertEqual(set(row),set(initial))
            self.assertEqual({key:value for key,value in row.items() if key!="args"},
                             {key:value for key,value in initial.items() if key!="args"})
            self.assertEqual(self.functions["encoded_arguments"](row["args"]),
                             self.functions["encoded_arguments"](initial["args"]))
            before=self.functions["encoded_arguments"](row["args"])
            expected,after=self.subject["cases"].expected(row)
            old_expected,old_after=original_reference.expected(initial)
            self.assertEqual(expected,old_expected)
            self.assertEqual(self.functions["encoded_arguments"](after),
                             self.functions["encoded_arguments"](old_after))
            self.assertEqual(self.functions["encoded_arguments"](row["args"]),before)
        adapter=(ROOT/"tests/linux_clocksource_limits_native_cases.py").read_text()
        self.assertIn("return source_reference.expected(case)",complete_block(adapter,"expected"))
        self.assertIn("source_cases.selected_cases()",complete_block(adapter,"selected_cases"))
        self.assertNotIn("linux_time64_native",adapter)
        self.assertEqual(ACTUAL_EXECUTION_EVENTS,[])


# End current limits integration.


# Begin current clockevent integration; full limits ancestors are explicit data.
CLOCKEVENT_COMPONENT = "clockevent_delta2ns"
CLOCKEVENT_EXPORTS = ("native_linux_clockevent_delta2ns_v1", "native_linux_cev_delta2ns_v1")
CLOCKEVENT_CONTROL_PARENT = "tests/fixtures/linux_clockevent_delta2ns_native_integration/test_linux_time64_native_static.limits.py.txt"
CLOCKEVENT_CONTROL_PARENT_GIT = "fece046c6d42f2fe0bd30676129e54a73cbca7ed"
CLOCKEVENT_LAUNCHER_PARENT = "tests/fixtures/linux_clockevent_delta2ns_native_integration/run_linux_ktime_leaf_checks.limits.py.txt"
CLOCKEVENT_DOC = "docs/native-linux-clockevent-delta2ns-v1-shared-integration.md"
CLOCKEVENT_NATIVE_GIT = "bb3528ef754a086c5851d4cb9f6e7cbbe47b35b9"
CLOCKEVENT_LAUNCHER_GIT = "bcb54c934822b86a8241ae82eaa7c32129733a3a"
CLOCKEVENT_MAKE_GIT = "f10b63615d7418faa1198f2c3214b9683964d90a"
CLOCKEVENT_WORKFLOW_GIT = "91a1e900a555fbdc172eade441e94cc1006b04d7"
CLOCKEVENT_BLOCK_START = "\n# Begin current clockevent integration; full limits ancestors are explicit data.\n"
CLOCKEVENT_BLOCK_END = "# End current clockevent integration.\n\n"
CLOCKEVENT_SYNTHETIC_EVIDENCE = {}
CLOCKEVENT_NATIVE_EDITS = json.loads(r'''[
  {
    "label": "append clockevent component only",
    "old": "    \"clocksource_limits\": \"linux_clocksource_limits_v1\",\n}",
    "new": "    \"clocksource_limits\": \"linux_clocksource_limits_v1\",\n    \"clockevent_delta2ns\": \"linux_clockevent_delta2ns_v1\",\n}",
    "count": 1,
    "position": 2026
  },
  {
    "label": "adapter supplies both ordered cases and reference export facade",
    "old": "    \"clocksource_limits\": (\"linux_clocksource_limits_native_cases\", \"linux_clocksource_limits_native_cases\"),\n}",
    "new": "    \"clocksource_limits\": (\"linux_clocksource_limits_native_cases\", \"linux_clocksource_limits_native_cases\"),\n    \"clockevent_delta2ns\": (\"linux_clockevent_delta2ns_native_cases\", \"linux_clockevent_delta2ns_native_cases\"),\n}",
    "count": 1,
    "position": 2909
  },
  {
    "label": "strict thirteen pinned data inputs before AST traversal",
    "old": "    if subject[\"name\"] == \"clocksource_limits\":\n        paths.update(subject[\"cases\"].author_data_paths(ROOT, component=subject[\"name\"]))\n    paths.add(ROOT / \"src/linux_dirent64_batch.hepta\")",
    "new": "    if subject[\"name\"] == \"clocksource_limits\":\n        paths.update(subject[\"cases\"].author_data_paths(ROOT, component=subject[\"name\"]))\n    if subject[\"name\"] == \"clockevent_delta2ns\":\n        paths.update(subject[\"cases\"].author_data_paths(ROOT, component=subject[\"name\"]))\n    paths.add(ROOT / \"src/linux_dirent64_batch.hepta\")",
    "count": 1,
    "position": 18672
  },
  {
    "label": "eight alignment offsets only for clockevent",
    "old": "def campaign_alignments(subject):\n    if subject.get(\"name\") == \"clocksource_limits\":",
    "new": "def campaign_alignments(subject):\n    if subject.get(\"name\") == \"clockevent_delta2ns\":\n        return (0, 1, 2, 3, 4, 5, 6, 7)\n    if subject.get(\"name\") == \"clocksource_limits\":",
    "count": 1,
    "position": 39421
  }
]''')
CLOCKEVENT_LAUNCHER_EDITS = json.loads(r'''[
  {
    "label": "append exact clockevent source branch",
    "old": "    \"expected_tests\": 26,\n    \"source_commit\": \"4ef759d77e60c8cca551a38a84182d50e715d5a6\"\n  }\n}",
    "new": "    \"expected_tests\": 26,\n    \"source_commit\": \"4ef759d77e60c8cca551a38a84182d50e715d5a6\"\n  },\n  \"clockevent_delta2ns\": {\n    \"tests\": [\n      [\n        \"tests/test_linux_clockevent_delta2ns_v1.py\",\n        \"ClockeventDelta2nsControls\",\n        19\n      ]\n    ],\n    \"expected_vectors\": 7278,\n    \"text_module\": \"linux_clockevent_delta2ns_v1_text\",\n    \"evidence_env\": \"\",\n    \"evidence_kind\": \"clockevent_globals\",\n    \"input_paths\": [\n      \"compatibility/hia-link-disjoint-toolchain-lock.json\",\n      \"compatibility/native-linux-clockevent-delta2ns-v1-abi.json\",\n      \"compatibility/native-linux-clockevent-delta2ns-v1-linux-source-lock.json\",\n      \"src/linux_clock_mult_shift_v1.hepta\",\n      \"src/linux_clockevent_delta2ns_v1.hepta\",\n      \"tests/fixtures/linux_clockevent_delta2ns_v1/clock_mult_shift_text.parent.py.txt\",\n      \"tests/fixtures/linux_clockevent_delta2ns_v1/literal_goldens.py.txt\",\n      \"tests/linux_clockevent_delta2ns_v1_cases.py\",\n      \"tests/linux_clockevent_delta2ns_v1_reference.py\",\n      \"tests/linux_clockevent_delta2ns_v1_text.py\",\n      \"tests/linux_reference/clock_mult_shift_locked/arch/x86/include/asm/div64.h\",\n      \"tests/linux_reference/clock_mult_shift_locked/include/asm-generic/div64.h\",\n      \"tests/linux_reference/clockevent_delta2ns_locked/include/linux/clockchips.h\",\n      \"tests/linux_reference/clockevent_delta2ns_locked/kernel/time/clockevents.c\",\n      \"tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_units_locked/include/linux/types.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h\",\n      \"tests/test_linux_clockevent_delta2ns_v1.py\",\n      \"tools/author_linux_clockevent_delta2ns_v1.py\"\n    ],\n    \"expected_tests\": 19,\n    \"source_commit\": \"409d2744f1816f20276b6516d328558ab82154a5\"\n  }\n}",
    "count": 1
  },
  {
    "label": "append only missing immutable clockevent pins",
    "old": "\n  \"tools/author_linux_clocksource_limits_v1.py\": {\n    \"bytes\": 45109,\n    \"git_blob\": \"83408a1828d1fa39d19d5a8d2ee31a4655bac09f\",\n    \"mode\": 420,\n    \"sha256\": \"b4f62994e3cf67d12c308e676e6f6abcb0d6e83928a743cb0b62db6f0d7e3a35\"\n  }\n}",
    "new": "\n  \"tools/author_linux_clocksource_limits_v1.py\": {\n    \"bytes\": 45109,\n    \"git_blob\": \"83408a1828d1fa39d19d5a8d2ee31a4655bac09f\",\n    \"mode\": 420,\n    \"sha256\": \"b4f62994e3cf67d12c308e676e6f6abcb0d6e83928a743cb0b62db6f0d7e3a35\"\n  },\n  \"compatibility/native-linux-clockevent-delta2ns-v1-abi.json\": {\n    \"bytes\": 4074,\n    \"git_blob\": \"a3c01cde4d6de3da2b1a5e4f15e5c0fabbd0194b\",\n    \"mode\": 420,\n    \"sha256\": \"c1cbbc88a1cb873c13afb4c5ff30ed994201491d10821830a033cbd9c224e77c\"\n  },\n  \"compatibility/native-linux-clockevent-delta2ns-v1-linux-source-lock.json\": {\n    \"bytes\": 7347,\n    \"git_blob\": \"aa50740eb7bd3bb43a7a22be0969d2c9b01b1aef\",\n    \"mode\": 420,\n    \"sha256\": \"abb9b2838cafc30bb4b29300a95e9e79db0c24ee24395a928b49f17082754712\"\n  },\n  \"src/linux_clockevent_delta2ns_v1.hepta\": {\n    \"bytes\": 10812,\n    \"git_blob\": \"06684abcdbb3ef63b0735bd1695d6684c3b01f22\",\n    \"mode\": 420,\n    \"sha256\": \"ed0866420f25837074a266632ca1f62e283fd00374cebdab5fb5de510afaa56a\"\n  },\n  \"tests/fixtures/linux_clockevent_delta2ns_v1/clock_mult_shift_text.parent.py.txt\": {\n    \"bytes\": 17917,\n    \"git_blob\": \"0c05b820fd9f5b4a9aed8d81be569991b8fc2c77\",\n    \"mode\": 420,\n    \"sha256\": \"f6e079e3c41110d25709fd6d1d42535827789bae8ff12d62aa7d8a258fec507b\"\n  },\n  \"tests/fixtures/linux_clockevent_delta2ns_v1/literal_goldens.py.txt\": {\n    \"bytes\": 1304,\n    \"git_blob\": \"acb9b11f9d07454be793e2fa438356afc9939f14\",\n    \"mode\": 420,\n    \"sha256\": \"0cb1775494b93712e08e9a999fe9b60e68656fe8b340a991ee4d3916a110c59d\"\n  },\n  \"tests/linux_clockevent_delta2ns_v1_cases.py\": {\n    \"bytes\": 3137,\n    \"git_blob\": \"67d3d51ee5e54bf96b8bb1f59125afd1f0d24a20\",\n    \"mode\": 420,\n    \"sha256\": \"68a3802482ff8be301cd7a8d502d7885b3b64676de98884dd5f2e97156ea7de1\"\n  },\n  \"tests/linux_clockevent_delta2ns_v1_reference.py\": {\n    \"bytes\": 1235,\n    \"git_blob\": \"c314eac154549043ee99ef0d2e8fd12d8a5a1a58\",\n    \"mode\": 420,\n    \"sha256\": \"ae41d8a7b0dd37f5dd3e38a100b0abe601a9e3c4cceefc6bc4a9bc66560f26f2\"\n  },\n  \"tests/linux_clockevent_delta2ns_v1_text.py\": {\n    \"bytes\": 18103,\n    \"git_blob\": \"559c4bb60878e55dd732a9ba01b40d36cddffb41\",\n    \"mode\": 420,\n    \"sha256\": \"ca097552c6122cfc85497d191b897744c738218ca92a4b4aa9ae82357eb65bc9\"\n  },\n  \"tests/linux_reference/clockevent_delta2ns_locked/include/linux/clockchips.h\": {\n    \"bytes\": 7833,\n    \"git_blob\": \"6adb72761246d544e73126d3ec4d86fa8650330d\",\n    \"mode\": 420,\n    \"sha256\": \"8416526efa072787513d039d7d5a2cdd234ccdf9c1b6924609c84318a0c569e5\"\n  },\n  \"tests/linux_reference/clockevent_delta2ns_locked/kernel/time/clockevents.c\": {\n    \"bytes\": 21367,\n    \"git_blob\": \"62ad7c000386ec0137fe7457714c938904d6f0d3\",\n    \"mode\": 420,\n    \"sha256\": \"a765e910ff8e0d3d1978b4393d58ad455982dda03b3b8a367d160c065647ece4\"\n  },\n  \"tests/test_linux_clockevent_delta2ns_v1.py\": {\n    \"bytes\": 34032,\n    \"git_blob\": \"a8d60c6b3912562c12f8ae8c177e730d3ab36e75\",\n    \"mode\": 420,\n    \"sha256\": \"f7a649a31c5eddd3b89240dfdbca555d3ba6696b8d5224b0ee60dc748c8ba1e2\"\n  },\n  \"tools/author_linux_clockevent_delta2ns_v1.py\": {\n    \"bytes\": 28128,\n    \"git_blob\": \"8b2dd77addb6d3212714aeb517d48d0d0a113a92\",\n    \"mode\": 420,\n    \"sha256\": \"938cf0863a2c94db2529c33ae44bc087ba739d937885284b4ca133068ff9e295\"\n  }\n}",
    "count": 1
  },
  {
    "label": "collect six original lists and existing VM counters",
    "old": "def run_controls(root, output, driver_before, component):",
    "new": "def clockevent_evidence(namespaces, config, text_module):\n    \"\"\"Collect original clockevent lists; do not replay the model or interpreter.\"\"\"\n    model = namespaces.get(config[\"tests\"][-1][0], {})\n    vectors = model.get(\"CORPUS_OBSERVATIONS\", [])\n    evidence = {\n        \"goldens\": model.get(\"GOLDEN_OBSERVATIONS\", []),\n        \"mutants\": model.get(\"MUTANT_OBSERVATIONS\", []),\n        \"divider\": model.get(\"DIVIDER_OBSERVATIONS\", []),\n        \"properties\": model.get(\"PROPERTY_OBSERVATIONS\", []),\n        \"parser\": model.get(\"PARSER_OBSERVATIONS\", []),\n        \"scope\": \"Original clockevent source/model observations; no replay or new oracle\",\n    }\n    counters = {} if text_module is None else dict(text_module.COUNTERS)\n    return vectors, evidence, counters\n\n\ndef run_controls(root, output, driver_before, component):",
    "count": 1
  },
  {
    "label": "one new collection branch after the original suite",
    "old": "        elif config[\"evidence_kind\"] == \"limits_globals\":\n",
    "new": "        elif config[\"evidence_kind\"] == \"clockevent_globals\":\n            vectors, evidence, interpreter_counters = clockevent_evidence(\n                namespaces, config, sys.modules.get(config[\"text_module\"]))\n        elif config[\"evidence_kind\"] == \"limits_globals\":\n",
    "count": 1
  }
]''')
CLOCKEVENT_MAKE_EDITS = json.loads(r'''[
  {
    "label": "append source target to explicit PHONY list",
    "old": " test-linux-time64-clocksource_limits-source\n",
    "new": " test-linux-time64-clocksource_limits-source test-linux-time64-clockevent_delta2ns-source\n",
    "count": 1
  },
  {
    "label": "new logged source branch; preserve all native and prior source recipes",
    "old": "build-linux-time64-native:\n",
    "new": "test-linux-time64-clockevent_delta2ns-source:\n\t$(call time64_alias_logged,clockevent-delta2ns-source,tools/run_linux_ktime_leaf_checks.py --component clockevent_delta2ns --output \"$(TIME64_NATIVE_WORK)/clockevent-delta2ns-source\")\n\nbuild-linux-time64-native:\n",
    "count": 1
  }
]''')
CLOCKEVENT_WORKFLOW_EDITS = json.loads(r'''[
  {
    "label": "same complete clockevent triggers in push and pull_request",
    "old": "      - 'tests/fixtures/linux_clocksource_limits_native_integration/**'\n",
    "new": "      - 'tests/fixtures/linux_clocksource_limits_native_integration/**'\n      - 'src/linux_clockevent_delta2ns_v1.hepta'\n      - 'compatibility/native-linux-clockevent-delta2ns-v1-*.json'\n      - 'tools/author_linux_clockevent_delta2ns_v1.py'\n      - 'tests/*clockevent_delta2ns*'\n      - 'docs/*clockevent-delta2ns*'\n      - 'tests/fixtures/linux_clockevent_delta2ns_v1/**'\n      - 'tests/fixtures/linux_clockevent_delta2ns_native/**'\n      - 'tests/fixtures/linux_clockevent_delta2ns_native_integration/**'\n      - 'tests/linux_reference/clockevent_delta2ns_locked/**'\n",
    "count": 2
  },
  {
    "label": "append only new component to existing matrix",
    "old": "        component: [values, arithmetic, timeval, calendar, predicates, jiffies, ktime, ktime_scalars, ktime_order, ktime_set, ktime_add_safe, ktime_delta, clocksource_delta, clocksource_cyc2ns, clock_mult_shift, clocksource_limits]",
    "new": "        component: [values, arithmetic, timeval, calendar, predicates, jiffies, ktime, ktime_scalars, ktime_order, ktime_set, ktime_add_safe, ktime_delta, clocksource_delta, clocksource_cyc2ns, clock_mult_shift, clocksource_limits, clockevent_delta2ns]",
    "count": 1
  }
]''')
CLOCKEVENT_SOURCE_PINS = json.loads(r'''{
  "compatibility/hia-link-disjoint-toolchain-lock.json": {
    "bytes": 4436,
    "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f",
    "mode": 420,
    "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04"
  },
  "compatibility/native-linux-clockevent-delta2ns-v1-abi.json": {
    "bytes": 4074,
    "git_blob": "a3c01cde4d6de3da2b1a5e4f15e5c0fabbd0194b",
    "mode": 420,
    "sha256": "c1cbbc88a1cb873c13afb4c5ff30ed994201491d10821830a033cbd9c224e77c"
  },
  "compatibility/native-linux-clockevent-delta2ns-v1-linux-source-lock.json": {
    "bytes": 7347,
    "git_blob": "aa50740eb7bd3bb43a7a22be0969d2c9b01b1aef",
    "mode": 420,
    "sha256": "abb9b2838cafc30bb4b29300a95e9e79db0c24ee24395a928b49f17082754712"
  },
  "docs/native-linux-clockevent-delta2ns-v1-native-integration.md": {
    "bytes": 8068,
    "git_blob": "2dbd7c207a93d3ad813cf3e8885ada1644e8ee54",
    "mode": 420,
    "sha256": "8fcb9baf0002e04ae79e2f9bd6f0d311bfd9516b740ee4eed3a40b610ae40852"
  },
  "docs/native-linux-clockevent-delta2ns-v1.md": {
    "bytes": 3786,
    "git_blob": "8148c0c21b630df50ee9fcc1d69fd593398f8585",
    "mode": 420,
    "sha256": "11bf5388c03606e97ee7f151add863f1944a8d53e947bbe317c05484b9132dc5"
  },
  "src/linux_clock_mult_shift_v1.hepta": {
    "bytes": 7477,
    "git_blob": "7e7b7566ef3f00537c5babc121589009bb2ca459",
    "mode": 420,
    "sha256": "89c205de952eff96722cbe0d596080c013a66def2e87b147e42d673a3eb690b8"
  },
  "src/linux_clockevent_delta2ns_v1.hepta": {
    "bytes": 10812,
    "git_blob": "06684abcdbb3ef63b0735bd1695d6684c3b01f22",
    "mode": 420,
    "sha256": "ed0866420f25837074a266632ca1f62e283fd00374cebdab5fb5de510afaa56a"
  },
  "tests/fixtures/linux_clockevent_delta2ns_native/abi.parent.json": {
    "bytes": 3901,
    "git_blob": "608398168471648b393e608cb3a1a76b44fc3b0f",
    "mode": 420,
    "sha256": "ebd294eab04ab7d584b87ae97c249958b369e5ba2d4f80a31ca879269c3829b6"
  },
  "tests/fixtures/linux_clockevent_delta2ns_native/author.parent.py.txt": {
    "bytes": 27964,
    "git_blob": "f88bd87b9295fa5c1dc96b87937b5ef0e4d7d062",
    "mode": 420,
    "sha256": "97bd5fce811320090bbb19ba6ab5e1f08d369bfc4215de4feed73121b540600d"
  },
  "tests/fixtures/linux_clockevent_delta2ns_v1/clock_mult_shift_text.parent.py.txt": {
    "bytes": 17917,
    "git_blob": "0c05b820fd9f5b4a9aed8d81be569991b8fc2c77",
    "mode": 420,
    "sha256": "f6e079e3c41110d25709fd6d1d42535827789bae8ff12d62aa7d8a258fec507b"
  },
  "tests/fixtures/linux_clockevent_delta2ns_v1/literal_goldens.py.txt": {
    "bytes": 1304,
    "git_blob": "acb9b11f9d07454be793e2fa438356afc9939f14",
    "mode": 420,
    "sha256": "0cb1775494b93712e08e9a999fe9b60e68656fe8b340a991ee4d3916a110c59d"
  },
  "tests/linux_clockevent_delta2ns_native_cases.py": {
    "bytes": 8262,
    "git_blob": "f888ab67844f08d12395250e359b61bd07f83742",
    "mode": 420,
    "sha256": "07348e17213b1c4bf1705c04fddd306d773f51db191b74fabbc55bf1fd7307d7"
  },
  "tests/linux_clockevent_delta2ns_v1_cases.py": {
    "bytes": 3137,
    "git_blob": "67d3d51ee5e54bf96b8bb1f59125afd1f0d24a20",
    "mode": 420,
    "sha256": "68a3802482ff8be301cd7a8d502d7885b3b64676de98884dd5f2e97156ea7de1"
  },
  "tests/linux_clockevent_delta2ns_v1_reference.py": {
    "bytes": 1235,
    "git_blob": "c314eac154549043ee99ef0d2e8fd12d8a5a1a58",
    "mode": 420,
    "sha256": "ae41d8a7b0dd37f5dd3e38a100b0abe601a9e3c4cceefc6bc4a9bc66560f26f2"
  },
  "tests/linux_clockevent_delta2ns_v1_text.py": {
    "bytes": 18103,
    "git_blob": "559c4bb60878e55dd732a9ba01b40d36cddffb41",
    "mode": 420,
    "sha256": "ca097552c6122cfc85497d191b897744c738218ca92a4b4aa9ae82357eb65bc9"
  },
  "tests/linux_reference/clock_mult_shift_locked/arch/x86/include/asm/div64.h": {
    "bytes": 3113,
    "git_blob": "8a2d343f977ec788f29104b1fa76c7f3b7576e47",
    "mode": 420,
    "sha256": "db53b75a92cb42107f5e7e98fabd6bff05a04720ad110755facaad5eac34a7fb"
  },
  "tests/linux_reference/clock_mult_shift_locked/include/asm-generic/div64.h": {
    "bytes": 6173,
    "git_blob": "25e7b4b58dcf55a395b9db72e01f2cd220da58a0",
    "mode": 420,
    "sha256": "288acb881f07893b78dde25bd9df2185db53442a38dc42de4ece20e34a7ccdb9"
  },
  "tests/linux_reference/clockevent_delta2ns_locked/include/linux/clockchips.h": {
    "bytes": 7833,
    "git_blob": "6adb72761246d544e73126d3ec4d86fa8650330d",
    "mode": 420,
    "sha256": "8416526efa072787513d039d7d5a2cdd234ccdf9c1b6924609c84318a0c569e5"
  },
  "tests/linux_reference/clockevent_delta2ns_locked/kernel/time/clockevents.c": {
    "bytes": 21367,
    "git_blob": "62ad7c000386ec0137fe7457714c938904d6f0d3",
    "mode": 420,
    "sha256": "a765e910ff8e0d3d1978b4393d58ad455982dda03b3b8a367d160c065647ece4"
  },
  "tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h": {
    "bytes": 321,
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "mode": 420,
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43"
  },
  "tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h": {
    "bytes": 1466,
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0",
    "mode": 420,
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b"
  },
  "tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h": {
    "bytes": 863,
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
    "mode": 420,
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a"
  },
  "tests/linux_reference/ktime_units_locked/include/linux/types.h": {
    "bytes": 7039,
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420,
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6"
  },
  "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h": {
    "bytes": 1107,
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
    "mode": 420,
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6"
  },
  "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h": {
    "bytes": 879,
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420,
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc"
  },
  "tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h": {
    "bytes": 2035,
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420,
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd"
  },
  "tests/test_linux_clockevent_delta2ns_native_cases.py": {
    "bytes": 32589,
    "git_blob": "54666679911602429b9f42a1bc6b949441dcef34",
    "mode": 420,
    "sha256": "63701ac6dabdae61c164cb068b826314e41d1aedbc35d08d421811283bced504"
  },
  "tests/test_linux_clockevent_delta2ns_v1.py": {
    "bytes": 34032,
    "git_blob": "a8d60c6b3912562c12f8ae8c177e730d3ab36e75",
    "mode": 420,
    "sha256": "f7a649a31c5eddd3b89240dfdbca555d3ba6696b8d5224b0ee60dc748c8ba1e2"
  },
  "tools/author_linux_clockevent_delta2ns_v1.py": {
    "bytes": 28128,
    "git_blob": "8b2dd77addb6d3212714aeb517d48d0d0a113a92",
    "mode": 420,
    "sha256": "938cf0863a2c94db2529c33ae44bc087ba739d937885284b4ca133068ff9e295"
  }
}''')
CLOCKEVENT_CURRENT_FILES = json.loads(r'''{
  ".github/workflows/native-linux-time64-values-v1.yml": {
    "bytes": 15175,
    "git_blob": "21d7f50e885fbe9ce042a6f3db03633f5e2561b3",
    "mode": 420,
    "sha256": "778961b01e7baf3b2e418da95cba60f66646167846b1b92d1fc3950475a253c9"
  },
  "tests/linux_time64_native.py": {
    "bytes": 52853,
    "git_blob": "264d5a949a17af1871b7e170bdc6bec43ea4ed3f",
    "mode": 420,
    "sha256": "ab32a4f41a1607384bc49bb60e73b7b92a9602eafa53c2c38f539c56c469e138"
  },
  "tools/linux_time64_native.mk": {
    "bytes": 13734,
    "git_blob": "35f18772c2283ff8fdc3bbeadc685c20d66cd659",
    "mode": 420,
    "sha256": "bf808c4c68cca9e892622004eae98fe4f84c3942e5c0aaa2e9f5d85f6df1e93b"
  },
  "tools/run_linux_ktime_leaf_checks.py": {
    "bytes": 89775,
    "git_blob": "07dfc489e3992ea0a267e1e7053fad1571e5eeec",
    "mode": 420,
    "sha256": "b693e7e6a06da3630dcddab2cfa8c50c5438263078959108e6732770c6e0a498"
  }
}''')
CLOCKEVENT_LAUNCHER_CONFIG = json.loads(r'''{
  "tests": [
    [
      "tests/test_linux_clockevent_delta2ns_v1.py",
      "ClockeventDelta2nsControls",
      19
    ]
  ],
  "expected_vectors": 7278,
  "text_module": "linux_clockevent_delta2ns_v1_text",
  "evidence_env": "",
  "evidence_kind": "clockevent_globals",
  "input_paths": [
    "compatibility/hia-link-disjoint-toolchain-lock.json",
    "compatibility/native-linux-clockevent-delta2ns-v1-abi.json",
    "compatibility/native-linux-clockevent-delta2ns-v1-linux-source-lock.json",
    "src/linux_clock_mult_shift_v1.hepta",
    "src/linux_clockevent_delta2ns_v1.hepta",
    "tests/fixtures/linux_clockevent_delta2ns_v1/clock_mult_shift_text.parent.py.txt",
    "tests/fixtures/linux_clockevent_delta2ns_v1/literal_goldens.py.txt",
    "tests/linux_clockevent_delta2ns_v1_cases.py",
    "tests/linux_clockevent_delta2ns_v1_reference.py",
    "tests/linux_clockevent_delta2ns_v1_text.py",
    "tests/linux_reference/clock_mult_shift_locked/arch/x86/include/asm/div64.h",
    "tests/linux_reference/clock_mult_shift_locked/include/asm-generic/div64.h",
    "tests/linux_reference/clockevent_delta2ns_locked/include/linux/clockchips.h",
    "tests/linux_reference/clockevent_delta2ns_locked/kernel/time/clockevents.c",
    "tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h",
    "tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h",
    "tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h",
    "tests/linux_reference/ktime_units_locked/include/linux/types.h",
    "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h",
    "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h",
    "tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h",
    "tests/test_linux_clockevent_delta2ns_v1.py",
    "tools/author_linux_clockevent_delta2ns_v1.py"
  ],
  "expected_tests": 19,
  "source_commit": "409d2744f1816f20276b6516d328558ab82154a5"
}''')
CLOCKEVENT_OUTSIDE_EDITS = json.loads(r"""[
  {
    "label": "bind actual candidate identities in SCALARS_ENTRY_PINS",
    "old": "SCALARS_ENTRY_PINS = {\n  \"tools/run_linux_ktime_scalars_v1_checks.py\": {\n    \"bytes\": 23334,\n    \"sha256\": \"1cf5a3a5ee8e96dca26c2dfc7576c7165957b7222453720bf572ecdb76187781\",\n    \"git_blob\": \"5909e51c018a1f309c1bc9360fe1a348aeb1cf88\",\n    \"mode\": 420\n  },\n  \"tools/linux_time64_native.mk\": {\n    \"bytes\": 12893,\n    \"sha256\": \"bb0b6fa16dd1f01fa8465eb774a615eec7b0a7e02c9018cda5e61993cdc230d1\",\n    \"git_blob\": \"458f19c7d0f72888ff33fec4c6e796f2d2b968b5\",\n    \"mode\": 420\n  },\n  \".github/workflows/native-linux-time64-values-v1.yml\": {\n    \"bytes\": 12818,\n    \"sha256\": \"ff6d6e370069d4f2ea45378b795b065a67c76bad91dec08c0a845574053ae127\",\n    \"git_blob\": \"9d6dea383703d08dd8a8fb79150826e2a95bcdf5\",\n    \"mode\": 420\n  }\n}",
    "new": "SCALARS_ENTRY_PINS = {\n  \"tools/run_linux_ktime_scalars_v1_checks.py\": {\n    \"bytes\": 23334,\n    \"sha256\": \"1cf5a3a5ee8e96dca26c2dfc7576c7165957b7222453720bf572ecdb76187781\",\n    \"git_blob\": \"5909e51c018a1f309c1bc9360fe1a348aeb1cf88\",\n    \"mode\": 420\n  },\n  \"tools/linux_time64_native.mk\": {\n    \"bytes\": 13170,\n    \"git_blob\": \"f10b63615d7418faa1198f2c3214b9683964d90a\",\n    \"mode\": 420,\n    \"sha256\": \"99257babc7075387970cff9d861c61350d0562ad8159a7e9ed5bf108b73b5490\"\n  },\n  \".github/workflows/native-linux-time64-values-v1.yml\": {\n    \"bytes\": 13837,\n    \"git_blob\": \"91a1e900a555fbdc172eade441e94cc1006b04d7\",\n    \"mode\": 420,\n    \"sha256\": \"ffa4ee62385ac5f3133fa85c772b6513035315f53d43a3a83d5099062445dc6c\"\n  }\n}",
    "count": 1,
    "position": 9402
  },
  {
    "label": "bind actual candidate identities in CYC_CURRENT_FILES",
    "old": "CYC_CURRENT_FILES = json.loads(r'''{\n  \"tests/linux_time64_native.py\": {\n    \"bytes\": 51627,\n    \"sha256\": \"b83ec244c6160bc4afc949efed4c3456004ba5d3e19495dfb7e10b6a2d507b36\",\n    \"git_blob\": \"c011a66d731cf332c3e1b7f9cd8aef6dc2ee841f\",\n    \"mode\": 420\n  },\n  \"tools/run_linux_ktime_leaf_checks.py\": {\n    \"bytes\": 69825,\n    \"sha256\": \"8b50d229e58d2970205482de9bb46ff49c117764b1c4ee7e3f059bc5873ebe04\",\n    \"git_blob\": \"4cf439e9bc6cb4f37ba9f538e0c1309b048ac1af\",\n    \"mode\": 420\n  },\n  \"tools/linux_time64_native.mk\": {\n    \"bytes\": 12893,\n    \"sha256\": \"bb0b6fa16dd1f01fa8465eb774a615eec7b0a7e02c9018cda5e61993cdc230d1\",\n    \"git_blob\": \"458f19c7d0f72888ff33fec4c6e796f2d2b968b5\",\n    \"mode\": 420\n  },\n  \".github/workflows/native-linux-time64-values-v1.yml\": {\n    \"bytes\": 12818,\n    \"sha256\": \"ff6d6e370069d4f2ea45378b795b065a67c76bad91dec08c0a845574053ae127\",\n    \"git_blob\": \"9d6dea383703d08dd8a8fb79150826e2a95bcdf5\",\n    \"mode\": 420\n  }\n}''')",
    "new": "CYC_CURRENT_FILES = json.loads(r'''{\n  \"tests/linux_time64_native.py\": {\n    \"bytes\": 52031,\n    \"git_blob\": \"bb3528ef754a086c5851d4cb9f6e7cbbe47b35b9\",\n    \"mode\": 420,\n    \"sha256\": \"d70bce7de5284c060df9a88beea4118833c4484bf15f625ec9cf741bbc7b370e\"\n  },\n  \"tools/run_linux_ktime_leaf_checks.py\": {\n    \"bytes\": 75866,\n    \"git_blob\": \"bcb54c934822b86a8241ae82eaa7c32129733a3a\",\n    \"mode\": 420,\n    \"sha256\": \"2f3c6059816b543076651fb5cc4b1df3e98efa5f2ce56e75fd6c01499dcecd24\"\n  },\n  \"tools/linux_time64_native.mk\": {\n    \"bytes\": 13170,\n    \"git_blob\": \"f10b63615d7418faa1198f2c3214b9683964d90a\",\n    \"mode\": 420,\n    \"sha256\": \"99257babc7075387970cff9d861c61350d0562ad8159a7e9ed5bf108b73b5490\"\n  },\n  \".github/workflows/native-linux-time64-values-v1.yml\": {\n    \"bytes\": 13837,\n    \"git_blob\": \"91a1e900a555fbdc172eade441e94cc1006b04d7\",\n    \"mode\": 420,\n    \"sha256\": \"ffa4ee62385ac5f3133fa85c772b6513035315f53d43a3a83d5099062445dc6c\"\n  }\n}''')",
    "count": 1,
    "position": 268211
  },
  {
    "label": "bind actual candidate identities in MULT_CURRENT_FILES",
    "old": "MULT_CURRENT_FILES = json.loads(r'''{\n  \"tests/linux_time64_native.py\": {\n    \"bytes\": 51627,\n    \"sha256\": \"b83ec244c6160bc4afc949efed4c3456004ba5d3e19495dfb7e10b6a2d507b36\",\n    \"git_blob\": \"c011a66d731cf332c3e1b7f9cd8aef6dc2ee841f\",\n    \"mode\": 420\n  },\n  \"tools/run_linux_ktime_leaf_checks.py\": {\n    \"bytes\": 69825,\n    \"sha256\": \"8b50d229e58d2970205482de9bb46ff49c117764b1c4ee7e3f059bc5873ebe04\",\n    \"git_blob\": \"4cf439e9bc6cb4f37ba9f538e0c1309b048ac1af\",\n    \"mode\": 420\n  },\n  \"tools/linux_time64_native.mk\": {\n    \"bytes\": 12893,\n    \"sha256\": \"bb0b6fa16dd1f01fa8465eb774a615eec7b0a7e02c9018cda5e61993cdc230d1\",\n    \"git_blob\": \"458f19c7d0f72888ff33fec4c6e796f2d2b968b5\",\n    \"mode\": 420\n  },\n  \".github/workflows/native-linux-time64-values-v1.yml\": {\n    \"bytes\": 12818,\n    \"sha256\": \"ff6d6e370069d4f2ea45378b795b065a67c76bad91dec08c0a845574053ae127\",\n    \"git_blob\": \"9d6dea383703d08dd8a8fb79150826e2a95bcdf5\",\n    \"mode\": 420\n  },\n  \"tests/linux_clock_mult_shift_native_cases.py\": {\n    \"bytes\": 6956,\n    \"sha256\": \"3843d52490f0180a1f576a221abcd1f39f24152292fa50f527f9302a9cdfb043\",\n    \"git_blob\": \"e93e3fcb2ca76543e2b88dd9e76d29cf96123da8\",\n    \"mode\": 420\n  },\n  \"tests/test_linux_clock_mult_shift_native_cases.py\": {\n    \"bytes\": 15759,\n    \"sha256\": \"366573c991e0e07298784ba1c46cf6f228b785021b870d58b686ca3da2e3eeef\",\n    \"git_blob\": \"8c89dbb1cdfd10fdb1663d0450840920fb907dcb\",\n    \"mode\": 420\n  },\n  \"docs/native-linux-clock-mult-shift-v1-integration.md\": {\n    \"bytes\": 7035,\n    \"sha256\": \"7437e81957ec831b6721f93ff43c08a0e54e0caba3ff561e145d71f34ae2b288\",\n    \"git_blob\": \"56ae197dad2e9da6ed0775f909535c38ae403714\",\n    \"mode\": 420\n  }\n}''')",
    "new": "MULT_CURRENT_FILES = json.loads(r'''{\n  \"tests/linux_time64_native.py\": {\n    \"bytes\": 52031,\n    \"git_blob\": \"bb3528ef754a086c5851d4cb9f6e7cbbe47b35b9\",\n    \"mode\": 420,\n    \"sha256\": \"d70bce7de5284c060df9a88beea4118833c4484bf15f625ec9cf741bbc7b370e\"\n  },\n  \"tools/run_linux_ktime_leaf_checks.py\": {\n    \"bytes\": 75866,\n    \"git_blob\": \"bcb54c934822b86a8241ae82eaa7c32129733a3a\",\n    \"mode\": 420,\n    \"sha256\": \"2f3c6059816b543076651fb5cc4b1df3e98efa5f2ce56e75fd6c01499dcecd24\"\n  },\n  \"tools/linux_time64_native.mk\": {\n    \"bytes\": 13170,\n    \"git_blob\": \"f10b63615d7418faa1198f2c3214b9683964d90a\",\n    \"mode\": 420,\n    \"sha256\": \"99257babc7075387970cff9d861c61350d0562ad8159a7e9ed5bf108b73b5490\"\n  },\n  \".github/workflows/native-linux-time64-values-v1.yml\": {\n    \"bytes\": 13837,\n    \"git_blob\": \"91a1e900a555fbdc172eade441e94cc1006b04d7\",\n    \"mode\": 420,\n    \"sha256\": \"ffa4ee62385ac5f3133fa85c772b6513035315f53d43a3a83d5099062445dc6c\"\n  },\n  \"tests/linux_clock_mult_shift_native_cases.py\": {\n    \"bytes\": 6956,\n    \"sha256\": \"3843d52490f0180a1f576a221abcd1f39f24152292fa50f527f9302a9cdfb043\",\n    \"git_blob\": \"e93e3fcb2ca76543e2b88dd9e76d29cf96123da8\",\n    \"mode\": 420\n  },\n  \"tests/test_linux_clock_mult_shift_native_cases.py\": {\n    \"bytes\": 15759,\n    \"sha256\": \"366573c991e0e07298784ba1c46cf6f228b785021b870d58b686ca3da2e3eeef\",\n    \"git_blob\": \"8c89dbb1cdfd10fdb1663d0450840920fb907dcb\",\n    \"mode\": 420\n  },\n  \"docs/native-linux-clock-mult-shift-v1-integration.md\": {\n    \"bytes\": 7035,\n    \"sha256\": \"7437e81957ec831b6721f93ff43c08a0e54e0caba3ff561e145d71f34ae2b288\",\n    \"git_blob\": \"56ae197dad2e9da6ed0775f909535c38ae403714\",\n    \"mode\": 420\n  }\n}''')",
    "count": 1,
    "position": 384091
  },
  {
    "label": "bind actual candidate identities in LIMITS_CURRENT_FILES",
    "old": "LIMITS_CURRENT_FILES = json.loads(r'''{\n  \"tests/linux_time64_native.py\": {\n    \"bytes\": 51627,\n    \"sha256\": \"b83ec244c6160bc4afc949efed4c3456004ba5d3e19495dfb7e10b6a2d507b36\",\n    \"git_blob\": \"c011a66d731cf332c3e1b7f9cd8aef6dc2ee841f\",\n    \"mode\": 420\n  },\n  \"tools/run_linux_ktime_leaf_checks.py\": {\n    \"bytes\": 69825,\n    \"sha256\": \"8b50d229e58d2970205482de9bb46ff49c117764b1c4ee7e3f059bc5873ebe04\",\n    \"git_blob\": \"4cf439e9bc6cb4f37ba9f538e0c1309b048ac1af\",\n    \"mode\": 420\n  },\n  \"tools/linux_time64_native.mk\": {\n    \"bytes\": 12893,\n    \"sha256\": \"bb0b6fa16dd1f01fa8465eb774a615eec7b0a7e02c9018cda5e61993cdc230d1\",\n    \"git_blob\": \"458f19c7d0f72888ff33fec4c6e796f2d2b968b5\",\n    \"mode\": 420\n  },\n  \".github/workflows/native-linux-time64-values-v1.yml\": {\n    \"bytes\": 12818,\n    \"sha256\": \"ff6d6e370069d4f2ea45378b795b065a67c76bad91dec08c0a845574053ae127\",\n    \"git_blob\": \"9d6dea383703d08dd8a8fb79150826e2a95bcdf5\",\n    \"mode\": 420\n  },\n  \"docs/native-linux-clocksource-limits-v1-shared-integration.md\": {\n    \"bytes\": 6504,\n    \"sha256\": \"94399aa3fe3ec688e6a4da3b29ae41633cf7179e5e7a12955cc5d7dbb25371d9\",\n    \"git_blob\": \"871bb3178864e9e55d4c10388d6757cb84af8b17\",\n    \"mode\": 420\n  },\n  \"docs/native-linux-clocksource-limits-v1-native-integration.md\": {\n    \"bytes\": 9710,\n    \"git_blob\": \"b558fc24dc276cc9634396f2589115c37e6902a7\",\n    \"mode\": 420,\n    \"sha256\": \"252ad5a20de034934c44179b0d32e5c718a3daada6592fdcb58f5d42a64dc4a0\"\n  },\n  \"tests/linux_clocksource_limits_native_cases.py\": {\n    \"bytes\": 7785,\n    \"git_blob\": \"31d7b1aa89bf70e7b8d0393e1dfc988ed85adfff\",\n    \"mode\": 420,\n    \"sha256\": \"6e60507f77c0c7bf0d2f334f59b52ddc2c2f63ac8e0df3ff0011c0c516cb753d\"\n  },\n  \"tests/test_linux_clocksource_limits_native_cases.py\": {\n    \"bytes\": 21416,\n    \"git_blob\": \"72b2ba20d8a7bcf7dc8ea188c91c917a71819ef6\",\n    \"mode\": 420,\n    \"sha256\": \"a3cf9a9a5c48b3654ec1a217592cd5b40c0e8e995c0c244a6d10e0e91e5389b4\"\n  }\n}''')",
    "new": "LIMITS_CURRENT_FILES = json.loads(r'''{\n  \"tests/linux_time64_native.py\": {\n    \"bytes\": 52031,\n    \"git_blob\": \"bb3528ef754a086c5851d4cb9f6e7cbbe47b35b9\",\n    \"mode\": 420,\n    \"sha256\": \"d70bce7de5284c060df9a88beea4118833c4484bf15f625ec9cf741bbc7b370e\"\n  },\n  \"tools/run_linux_ktime_leaf_checks.py\": {\n    \"bytes\": 75866,\n    \"git_blob\": \"bcb54c934822b86a8241ae82eaa7c32129733a3a\",\n    \"mode\": 420,\n    \"sha256\": \"2f3c6059816b543076651fb5cc4b1df3e98efa5f2ce56e75fd6c01499dcecd24\"\n  },\n  \"tools/linux_time64_native.mk\": {\n    \"bytes\": 13170,\n    \"git_blob\": \"f10b63615d7418faa1198f2c3214b9683964d90a\",\n    \"mode\": 420,\n    \"sha256\": \"99257babc7075387970cff9d861c61350d0562ad8159a7e9ed5bf108b73b5490\"\n  },\n  \".github/workflows/native-linux-time64-values-v1.yml\": {\n    \"bytes\": 13837,\n    \"git_blob\": \"91a1e900a555fbdc172eade441e94cc1006b04d7\",\n    \"mode\": 420,\n    \"sha256\": \"ffa4ee62385ac5f3133fa85c772b6513035315f53d43a3a83d5099062445dc6c\"\n  },\n  \"docs/native-linux-clocksource-limits-v1-shared-integration.md\": {\n    \"bytes\": 6504,\n    \"sha256\": \"94399aa3fe3ec688e6a4da3b29ae41633cf7179e5e7a12955cc5d7dbb25371d9\",\n    \"git_blob\": \"871bb3178864e9e55d4c10388d6757cb84af8b17\",\n    \"mode\": 420\n  },\n  \"docs/native-linux-clocksource-limits-v1-native-integration.md\": {\n    \"bytes\": 9710,\n    \"git_blob\": \"b558fc24dc276cc9634396f2589115c37e6902a7\",\n    \"mode\": 420,\n    \"sha256\": \"252ad5a20de034934c44179b0d32e5c718a3daada6592fdcb58f5d42a64dc4a0\"\n  },\n  \"tests/linux_clocksource_limits_native_cases.py\": {\n    \"bytes\": 7785,\n    \"git_blob\": \"31d7b1aa89bf70e7b8d0393e1dfc988ed85adfff\",\n    \"mode\": 420,\n    \"sha256\": \"6e60507f77c0c7bf0d2f334f59b52ddc2c2f63ac8e0df3ff0011c0c516cb753d\"\n  },\n  \"tests/test_linux_clocksource_limits_native_cases.py\": {\n    \"bytes\": 21416,\n    \"git_blob\": \"72b2ba20d8a7bcf7dc8ea188c91c917a71819ef6\",\n    \"mode\": 420,\n    \"sha256\": \"a3cf9a9a5c48b3654ec1a217592cd5b40c0e8e995c0c244a6d10e0e91e5389b4\"\n  }\n}''')",
    "count": 1,
    "position": 437109
  },
  {
    "label": "exact clockevent before limits ancestor normalization",
    "old": "def restore_limits_if_current(source):\n    actual = static.git_blob(source.encode())",
    "new": "def restore_limits_if_current(source):\n    source = restore_clockevent_if_current(source)\n    actual = static.git_blob(source.encode())",
    "count": 1,
    "position": 452930
  },
  {
    "label": "explicit historical limits native",
    "old": "class LimitsIntegrationControls(unittest.TestCase):\n    @classmethod\n    def setUpClass(cls):\n        cls.current = (ROOT / \"tests/linux_time64_native.py\").read_text()",
    "new": "class LimitsIntegrationControls(unittest.TestCase):\n    @classmethod\n    def setUpClass(cls):\n        cls.current = restore_clockevent_if_current((ROOT / \"tests/linux_time64_native.py\").read_text())",
    "count": 1,
    "position": 458673
  },
  {
    "label": "historical limits full controls bind complete exact parent",
    "old": "    def test_limits_full_inverse_and_all_ninety_prior_methods(self):\n        parent = (ROOT / LIMITS_CONTROL_PARENT).read_text()\n        self.assertEqual(static.git_blob(parent.encode()), LIMITS_CONTROL_PARENT_GIT)\n        current = Path(__file__).read_text()\n        prior, actual = limits_prior_methods(parent), limits_prior_methods(current)\n        self.assertEqual(set(prior), set(actual))\n        self.assertEqual(sum(prior[key] == actual[key] for key in prior), 88)\n        for edit in reversed(LIMITS_PRIOR_METHOD_EDITS):\n            self.assertEqual(current.count(edit[\"new\"]), 1)\n            current = current.replace(edit[\"new\"], edit[\"old\"], 1)\n        self.assertEqual(limits_prior_methods(current), prior)\n        current = Path(__file__).read_text()\n        start = current.index(LIMITS_BLOCK_START)\n        end = current.index(LIMITS_BLOCK_END, start) + len(LIMITS_BLOCK_END)\n        restored = current[:start] + current[end:]\n        for edit in reversed(LIMITS_OUTSIDE_EDITS):\n            self.assertEqual(restored.count(edit[\"new\"]), edit.get(\"count\", 1))\n            restored = restored.replace(edit[\"new\"], edit[\"old\"])\n        self.assertEqual(restored, parent)\n        self.assertEqual(static.git_blob(self.ancestor.encode()), MULT_NATIVE_GIT)\n        for edit in LIMITS_NATIVE_EDITS:\n            with self.assertRaises(AssertionError):\n                restore_limits_text(self.current.replace(edit[\"new\"], edit[\"new\"] + \" \", 1),\n                                    LIMITS_NATIVE_EDITS, LIMITS_NATIVE_GIT, MULT_NATIVE_GIT)\n        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])\n",
    "new": "    def test_limits_full_inverse_and_all_ninety_prior_methods(self):\n        parent = (ROOT / LIMITS_CONTROL_PARENT).read_text()\n        self.assertEqual(static.git_blob(parent.encode()), LIMITS_CONTROL_PARENT_GIT)\n        current = restore_clockevent_control_text(Path(__file__).read_text())\n        prior, actual = limits_prior_methods(parent), limits_prior_methods(current)\n        self.assertEqual(set(prior), set(actual))\n        self.assertEqual(sum(prior[key] == actual[key] for key in prior), 88)\n        for edit in reversed(LIMITS_PRIOR_METHOD_EDITS):\n            self.assertEqual(current.count(edit[\"new\"]), 1)\n            current = current.replace(edit[\"new\"], edit[\"old\"], 1)\n        self.assertEqual(limits_prior_methods(current), prior)\n        current = restore_clockevent_control_text(Path(__file__).read_text())\n        start = current.index(LIMITS_BLOCK_START)\n        end = current.index(LIMITS_BLOCK_END, start) + len(LIMITS_BLOCK_END)\n        restored = current[:start] + current[end:]\n        for edit in reversed(LIMITS_OUTSIDE_EDITS):\n            self.assertEqual(restored.count(edit[\"new\"]), edit.get(\"count\", 1))\n            restored = restored.replace(edit[\"new\"], edit[\"old\"])\n        self.assertEqual(restored, parent)\n        self.assertEqual(static.git_blob(self.ancestor.encode()), MULT_NATIVE_GIT)\n        for edit in LIMITS_NATIVE_EDITS:\n            with self.assertRaises(AssertionError):\n                restore_limits_text(self.current.replace(edit[\"new\"], edit[\"new\"] + \" \", 1),\n                                    LIMITS_NATIVE_EDITS, LIMITS_NATIVE_GIT, MULT_NATIVE_GIT)\n        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])\n",
    "count": 1,
    "position": 459441
  },
  {
    "label": "historical launcher explicit parent",
    "old": "    def test_actual_limits_eighth_launcher_branch_collects_all_original_lists(self):\n        current = (ROOT / CYC_LAUNCHER).read_text()\n",
    "new": "    def test_actual_limits_eighth_launcher_branch_collects_all_original_lists(self):\n        current = restore_clockevent_if_current((ROOT / CYC_LAUNCHER).read_text())\n",
    "count": 1,
    "position": 473914
  },
  {
    "label": "historical Make/workflow explicit parents",
    "old": "    def test_actual_limits_make_workflow_inverse_and_all_trigger_paths(self):\n        make=(ROOT/\"tools/linux_time64_native.mk\").read_text()\n        workflow=(ROOT/\".github/workflows/native-linux-time64-values-v1.yml\").read_text()\n",
    "new": "    def test_actual_limits_make_workflow_inverse_and_all_trigger_paths(self):\n        make=restore_clockevent_if_current((ROOT/\"tools/linux_time64_native.mk\").read_text())\n        workflow=restore_clockevent_if_current((ROOT/\".github/workflows/native-linux-time64-values-v1.yml\").read_text())\n",
    "count": 1,
    "position": 479383
  },
  {
    "label": "actual extended before inventory",
    "old": "    before = limits_snapshot()\n",
    "new": "    before = clockevent_snapshot()\n",
    "count": 1,
    "position": 484575
  },
  {
    "label": "actual extended after inventory",
    "old": "    after = limits_snapshot()\n",
    "new": "    after = clockevent_snapshot()\n",
    "count": 1,
    "position": 486611
  },
  {
    "label": "retain old130 plus actual new12",
    "old": "    suite = unittest.TestSuite((historical, added, clock, cyc, adapter, mult, mult_adapter, limits))\n    assert suite.countTestCases() == 130\n",
    "new": "    clockevent = unittest.defaultTestLoader.loadTestsFromTestCase(ClockeventIntegrationControls)\n    assert clockevent.countTestCases() == 12\n    suite = unittest.TestSuite((historical, added, clock, cyc, adapter, mult, mult_adapter, limits, clockevent))\n    assert suite.countTestCases() == 142\n",
    "count": 1,
    "position": 486408
  },
  {
    "label": "accurate final current clockevent scope and counts",
    "old": "    static.write_json(OUTPUT / \"report.json\", report)\n",
    "new": "    report.update({\n        \"source_revision\": \"clockevent-native-integration-source-r1\",\n        \"current_native_git\": CLOCKEVENT_NATIVE_GIT, \"current_launcher_git\": CLOCKEVENT_LAUNCHER_GIT,\n        \"current_static_git\": THREE_STATIC_GIT,\n        \"retained_prior_shared_methods\": 102, \"retained_prior_shared_methods_whole\": 99,\n        \"prior_shared_methods_extended_by_explicit_parent_restoration\": 3,\n        \"retained_adapter_methods\": 28, \"new_clockevent_integration_controls\": 12,\n        \"clockevent_original_source19_reexecuted\": False,\n        \"clockevent_independent_adapter16_reexecuted\": False,\n        \"clockevent_independent_adapter16_report\": \"fcc93c6e9c92015ecec66f28f696ee615d242dd8\",\n        \"clockevent_independent_adapter16_original_records\": \"4a913cb1a632689b564f59bb9cc7765dae68c6df\",\n        \"clockevent_corpus_vectors\": 7278 if result.wasSuccessful() else None,\n        \"clockevent_synthetic_observer\": CLOCKEVENT_SYNTHETIC_EVIDENCE,\n        \"clockevent_actual_native_calls\": 0, \"clockevent_native_plan_calls\": 58224,\n        \"clockevent_native_plan_journal_events\": 116448,\n        \"clockevent_native_plan_alignments\": list(range(8)),\n        \"clockevent_native_plan_complete_root_span_bytes\": 4862216,\n        \"clockevent_source_pins\": CLOCKEVENT_SOURCE_PINS,\n        \"clockevent_prior_control_parent\": CLOCKEVENT_CONTROL_PARENT_GIT,\n        \"current_candidate_control_scope\": (\n            \"Previous130 retained:99 whole shared methods,three explicit full-parent restorations,\"\n            \"28 unchanged earlier adapter methods. Twelve current clockevent checks include58224\"\n            \"complete synthetic observations, never native calls.\"),\n        \"source_scope\": (\n            \"Explicit217-path union of prior196 and all29 frozen clockevent adapter sources,\"\n            \"new guide and two full parent data fixtures. No complete native/launcher import;\"\n            \"named pure functions and independent models only. Original clockevent19/adapter16\"\n            \"are not rerun. Future native build closure is separate.\"),\n    })\n    static.write_json(OUTPUT / \"report.json\", report)\n",
    "count": 1,
    "position": 499592
  }
]""")

def restore_clockevent_if_current(source):
    """Normalize only exact published-parent/candidate texts, never arbitrary edits."""
    source = restore_nsecs_if_current(source)
    actual = static.git_blob(source.encode())
    for current, parent, edits in (
        (CLOCKEVENT_NATIVE_GIT, LIMITS_NATIVE_GIT, CLOCKEVENT_NATIVE_EDITS),
        (CLOCKEVENT_LAUNCHER_GIT, LIMITS_LAUNCHER_GIT, CLOCKEVENT_LAUNCHER_EDITS),
        (CLOCKEVENT_MAKE_GIT, LIMITS_MAKE_GIT, CLOCKEVENT_MAKE_EDITS),
        (CLOCKEVENT_WORKFLOW_GIT, LIMITS_WORKFLOW_GIT, CLOCKEVENT_WORKFLOW_EDITS),
    ):
        if actual == current:
            return restore_limits_text(source, edits, current, parent)
    return source


def restore_clockevent_control_text(source):
    source = restore_nsecs_control_text(source)
    if static.git_blob(source.encode()) == CLOCKEVENT_CONTROL_PARENT_GIT:
        return source
    assert source.count(CLOCKEVENT_BLOCK_START) == source.count(CLOCKEVENT_BLOCK_END) == 1
    start = source.index(CLOCKEVENT_BLOCK_START)
    end = source.index(CLOCKEVENT_BLOCK_END, start) + len(CLOCKEVENT_BLOCK_END)
    source = source[:start] + source[end:]
    for edit in reversed(CLOCKEVENT_OUTSIDE_EDITS):
        assert source.count(edit["new"]) == edit.get("count", 1)
        source = source.replace(edit["new"], edit["old"])
    assert static.git_blob(source.encode()) == CLOCKEVENT_CONTROL_PARENT_GIT
    return source


def clockevent_inputs():
    return sorted(set(limits_inputs()) | {ROOT / name for name in CLOCKEVENT_SOURCE_PINS}
                  | {ROOT / name for name in CLOCKEVENT_CURRENT_FILES}
                  | {ROOT / CLOCKEVENT_DOC, ROOT / CLOCKEVENT_CONTROL_PARENT,
                     ROOT / CLOCKEVENT_LAUNCHER_PARENT})


def clockevent_snapshot():
    result = {}
    for path in clockevent_inputs():
        assert path.resolve() == path and path.is_file() and not path.is_symlink()
        raw = path.read_bytes()
        result[path.relative_to(ROOT).as_posix()] = {
            "bytes": len(raw), "sha256": static.sha(raw),
            "git_blob": static.git_blob(raw), "mode": stat.S_IMODE(path.stat().st_mode)}
    return result


def clockevent_prior_methods(source):
    wanted = {"StaticAdmissionControls", "ThreeLeafIntegrationControls",
              "ClocksourceIntegrationControls", "Cyc2nsIntegrationControls",
              "MultShiftIntegrationControls", "LimitsIntegrationControls"}
    lines, result = source.splitlines(keepends=True), {}
    for node in ast.parse(source).body:
        if isinstance(node, ast.ClassDef) and node.name in wanted:
            for child in node.body:
                if isinstance(child, ast.FunctionDef) and child.name.startswith("test_"):
                    result[(node.name, child.name)] = "".join(lines[child.lineno - 1:child.end_lineno])
    assert len(result) == 102
    return result


def clockevent_data_branch(source, root, subject):
    whole = ast.parse(complete_block(source, "source_paths")).body[0]
    expected = ast.parse('if subject["name"] == "clockevent_delta2ns":\n'
                         '    paths.update(subject["cases"].author_data_paths(ROOT, component=subject["name"]))\n').body[0]
    nodes = [node for node in whole.body
             if isinstance(node, ast.If) and ast.dump(node) == ast.dump(expected)]
    assert len(nodes) == 1
    namespace = {"ROOT": root, "subject": subject, "paths": set()}
    exec(compile(ast.Module(body=nodes, type_ignores=[]),
                 "exact-clockevent-data-insertion.pure-control", "exec"), namespace)
    return namespace["paths"]


def clockevent_observation(case, alignment, functions, subject):
    result, expected = subject["cases"].expected(case)
    index = case["output_index"]
    assert index in (3, 4) and len(case["args"]) == index + 1
    prefix = functions["guard"](index, 0, 32 + alignment)
    suffix = functions["guard"](index, 1, 32)
    base = 0x700000 + index * 0x10000
    root = {"index": index, "allocation_address": base, "address": base + len(prefix),
            "before_hex": (prefix + bytes(case["args"][index]) + suffix).hex(),
            "after_hex": (prefix + bytes(expected[index]) + suffix).hex()}
    return {"id": case["id"], "entry": case["entry"], "alignment": alignment,
            "result": result, "arguments": functions["encoded_arguments"](case["args"]),
            "roots": [root]}


def clockevent_model_journal(subject, functions, rows):
    path = OUTPUT / "clockevent-synthetic-observations.jsonl"
    counts = {name: 0 for name in CLOCKEVENT_EXPORTS}
    records = spans = successes = refusals = 0
    with path.open("x", encoding="utf-8") as stream:
        for alignment in functions["campaign_alignments"](subject):
            for case in rows:
                observation = clockevent_observation(case, alignment, functions, subject)
                spans += functions["validate_observation"](case, alignment, observation, subject)
                records += 1
                counts[case["entry"]] += 1
                if observation["result"] == 0:
                    successes += 1
                else:
                    assert observation["result"] == (1 << 64) - 22
                    assert all(row["before_hex"] == row["after_hex"] for row in observation["roots"])
                    refusals += 1
                stream.write(json.dumps(observation, sort_keys=True) + "\n")
    assert records == 58224 and counts == dict(zip(CLOCKEVENT_EXPORTS, (17904, 40320)))
    assert spans == 4862216 and (successes, refusals) == (49264, 8960)
    raw = path.read_bytes()
    result = {"path": str(path), "bytes": len(raw), "sha256": static.sha(raw),
              "git_blob": static.git_blob(raw), "mode": stat.S_IMODE(path.stat().st_mode),
              "rows": records, "complete_synthetic_root_span_bytes": spans,
              "per_entry": counts, "successes": successes, "refusals": refusals,
              "scope": "Independent integer model and complete synthetic roots; zero native calls"}
    CLOCKEVENT_SYNTHETIC_EVIDENCE.update(result)
    return result


class ClockeventIntegrationControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.current = restore_nsecs_if_current((ROOT / "tests/linux_time64_native.py").read_text())
        assert static.git_blob(cls.current.encode()) == CLOCKEVENT_NATIVE_GIT
        cls.ancestor = restore_limits_text(cls.current, CLOCKEVENT_NATIVE_EDITS,
                                          CLOCKEVENT_NATIVE_GIT, LIMITS_NATIVE_GIT)
        cls.helper = (ROOT / "tests/linux_time64_native_static.py").read_bytes()
        assert static.git_blob(cls.helper) == THREE_STATIC_GIT
        cls.functions = pure_clock_functions(cls.current, ROOT)
        cls.subject = cls.functions["component"](CLOCKEVENT_COMPONENT)
        cls.rows = cls.functions["validate_cases"](cls.subject)

    def test_clockevent_full_inverse_and_all_102_prior_shared_methods(self):
        parent = (ROOT / CLOCKEVENT_CONTROL_PARENT).read_text()
        self.assertEqual(static.git_blob(parent.encode()), CLOCKEVENT_CONTROL_PARENT_GIT)
        current = restore_nsecs_control_text(Path(__file__).read_text())
        prior, actual = clockevent_prior_methods(parent), clockevent_prior_methods(current)
        self.assertEqual(set(prior), set(actual))
        changed = {key for key in prior if prior[key] != actual[key]}
        self.assertEqual(changed, {
            ("LimitsIntegrationControls", "test_limits_full_inverse_and_all_ninety_prior_methods"),
            ("LimitsIntegrationControls", "test_actual_limits_eighth_launcher_branch_collects_all_original_lists"),
            ("LimitsIntegrationControls", "test_actual_limits_make_workflow_inverse_and_all_trigger_paths")})
        self.assertEqual(sum(prior[key] == actual[key] for key in prior), 99)
        self.assertEqual(restore_clockevent_control_text(current), parent)
        self.assertEqual(static.git_blob(self.ancestor.encode()), LIMITS_NATIVE_GIT)
        for edits, raw, actual_git, old_git in (
            (CLOCKEVENT_NATIVE_EDITS, self.current, CLOCKEVENT_NATIVE_GIT, LIMITS_NATIVE_GIT),
            (CLOCKEVENT_LAUNCHER_EDITS, (ROOT/CYC_LAUNCHER).read_text(),
             CLOCKEVENT_LAUNCHER_GIT, LIMITS_LAUNCHER_GIT),
            (CLOCKEVENT_MAKE_EDITS, (ROOT/"tools/linux_time64_native.mk").read_text(),
             CLOCKEVENT_MAKE_GIT, LIMITS_MAKE_GIT),
            (CLOCKEVENT_WORKFLOW_EDITS, (ROOT/".github/workflows/native-linux-time64-values-v1.yml").read_text(),
             CLOCKEVENT_WORKFLOW_GIT, LIMITS_WORKFLOW_GIT)):
            raw = restore_nsecs_if_current(raw)
            self.assertEqual(static.git_blob(raw.encode()), actual_git)
            for edit in edits:
                with self.assertRaises(AssertionError):
                    restore_limits_text(raw.replace(edit["new"],edit["new"]+" ",1),
                                        edits,actual_git,old_git)
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])

    def test_actual_clockevent_registry_and_all_sixteen_prior_alignment_policies(self):
        old = literal_assignment(self.ancestor, "COMPONENTS")
        corpora = literal_assignment(self.ancestor, "CORPUS_MODULES")
        self.assertEqual(len(old), 16)
        self.assertEqual(literal_assignment(self.current, "COMPONENTS"),
                         old | {CLOCKEVENT_COMPONENT: "linux_clockevent_delta2ns_v1"})
        self.assertEqual(literal_assignment(self.current, "CORPUS_MODULES"),
                         corpora | {CLOCKEVENT_COMPONENT: ("linux_clockevent_delta2ns_native_cases",
                                                          "linux_clockevent_delta2ns_native_cases")})
        self.assertIs(self.subject["cases"], self.subject["reference"])
        self.assertEqual(self.subject["cases"].__name__, "linux_clockevent_delta2ns_native_cases")
        self.assertEqual(tuple(self.subject["reference"].EXPORTS), CLOCKEVENT_EXPORTS)
        previous = pure_clock_functions(self.ancestor, ROOT)
        for name in old:
            for codes in ([1], [1,1,1,1,1,1], [6,7], [1,7], [1,1,1,1,7]):
                sample = {"name": name, "exports": [{"parameter_codes": codes}]}
                self.assertEqual(self.functions["campaign_alignments"](sample),
                                 previous["campaign_alignments"](sample))
        self.assertEqual(self.functions["campaign_alignments"](self.subject), tuple(range(8)))
        self.assertEqual(literal_assignment(self.current, "ALIGNMENTS"), (0,1))

    def test_actual_clockevent_two_exact_records_and_672_metadata(self):
        contract = self.subject["contract"]
        records = [[CLOCKEVENT_EXPORTS[0],2,[1,1,1,7],1,12,5,0,1],
                   [CLOCKEVENT_EXPORTS[1],2,[1,1,1,1,7],1,12,6,0,1]]
        self.assertEqual(self.functions["expected_records"](self.subject),records)
        self.assertEqual(static.expected_records(contract),records)
        composition=static.composition(contract)
        self.assertEqual(composition, {
            "roles":["time64"], "exports":list(CLOCKEVENT_EXPORTS), "objects":1,
            "records":2, "relocations":0, "export_count":2, "metadata_bytes":672})
        self.assertEqual(contract["expected_object"]["metadata_bytes"],32+320*len(records))
        self.assertNotEqual(composition["metadata_bytes"],352*len(records))
        self.assertEqual([(row["name"],row["offset"],row["bytes"]) for row in contract["output_fields"]],
                         [("nanoseconds",0,8),("corrected_mult",8,8)])
        self.assertEqual(contract["linux_reference"],
                         {"commit":contract["linux_commit"],"lock":contract["linux_source_lock"]})
        variants=[]
        for key,value in (("profile","other"),("imports",["foreign"]),("import_count",1),("export_count",3)):
            bad=copy.deepcopy(contract);bad[key]=value;variants.append(bad)
        for index,key,value in ((1,"scalar_register_words",7),(1,"metadata_contract",0),
                                (1,"parameter_codes",[6,6,6,7]),(1,"effect_mask",-1)):
            bad=copy.deepcopy(contract);bad["exports"][index][key]=value;variants.append(bad)
        for index in range(2):
            bad=copy.deepcopy(contract)
            bad["exports"][index].update(result="bool",result_code=5,canonical_result_values=[0,1])
            variants.append(bad)
        for bad in variants:
            with self.assertRaises(AssertionError):
                static.composition(bad)
        self.assertEqual(static.git_blob(self.helper),THREE_STATIC_GIT)

    def test_actual_clockevent_13_pins_exact_11_linux_paths_and_scoped_reader(self):
        import linux_clockevent_delta2ns_native_cases as adapter
        body=complete_block(self.current,"source_paths")
        insertion=('    if subject["name"] == "clockevent_delta2ns":\n'
                   '        paths.update(subject["cases"].author_data_paths(ROOT, component=subject["name"]))\n')
        self.assertEqual(body.count(insertion),1)
        self.assertLess(body.index(insertion),body.index("    pending = list(paths)"))
        self.assertEqual(body.replace(insertion,"",1),complete_block(self.ancestor,"source_paths"))
        pins={row["path"]:row for row in adapter.AUTHOR_DATA_PINS}
        self.assertEqual(len(pins),13)
        self.assertEqual(clockevent_data_branch(self.current,ROOT,self.subject),
                         {ROOT/name for name in pins})
        class ForbiddenCases:
            def author_data_paths(self,*args,**kwargs):
                raise AssertionError("unrelated component must not read clockevent data")
        for name in literal_assignment(self.ancestor,"COMPONENTS"):
            self.assertEqual(clockevent_data_branch(self.current,object(),
                {"name":name,"cases":ForbiddenCases()}),set())
        lock_name=self.subject["contract"]["linux_reference"]["lock"]
        lock=json.loads((ROOT/lock_name).read_bytes())
        self.assertIs(type(lock["files"]),list)
        self.assertEqual(len(lock["files"]),11)
        linux_paths=set()
        for row in lock["files"]:
            name=row["local_path"];self.assertNotIn(name,linux_paths);linux_paths.add(name)
            pin=pins[name]
            for key in ("bytes","sha256","git_blob"):
                self.assertEqual(pin[key],row[key],(name,key))
            self.assertEqual(pin["mode"],0o644)
        self.assertEqual(set(pins)-linux_paths,
                         {"compatibility/hia-link-disjoint-toolchain-lock.json",
                          "src/linux_clock_mult_shift_v1.hepta"})
        self.assertEqual(self.functions["locked_linux_paths"](self.subject),
                         {ROOT/lock_name}|{ROOT/name for name in linux_paths})

    def test_actual_clockevent_all7278_rows_and_58224_complete_synthetic_roots(self):
        self.assertEqual(len(self.rows),7278)
        self.assertEqual({name:sum(row["entry"]==name for row in self.rows)
                          for name in CLOCKEVENT_EXPORTS},dict(zip(CLOCKEVENT_EXPORTS,(2238,5040))))
        self.assertEqual(len({row["id"] for row in self.rows}),7278)
        keys={(row["entry"],tuple(row["args"][:-1]),len(row["args"][-1])) for row in self.rows}
        self.assertEqual(len(self.rows)-len(keys),69)
        result=clockevent_model_journal(self.subject,self.functions,self.rows)
        self.assertEqual((result["rows"],result["complete_synthetic_root_span_bytes"]),
                         (58224,4862216))
        self.assertEqual((result["successes"],result["refusals"]),(49264,8960))
        self.assertEqual(ACTUAL_EXECUTION_EVENTS,[])

    def test_actual_clockevent_two_full_outputs_and_raw_argument_preservation(self):
        mask=(1<<64)-1
        fixtures=[
            (CLOCKEVENT_EXPORTS[0],[7001,7,0],1001,7),
            (CLOCKEVENT_EXPORTS[1],[7001,7,0,1],1000,7),
            (CLOCKEVENT_EXPORTS[1],[1001,0,0,0],1001,1),
            (CLOCKEVENT_EXPORTS[1],[mask-2,3,0,0],6148914691236517204,3),
            (CLOCKEVENT_EXPORTS[1],[1,1,63,0],1<<63,1)]
        for entry,words,ns,mult in fixtures:
            case={"id":"literal-both-words","entry":entry,"output_index":len(words),
                  "args":[*words,bytearray(b"\xa5"*16)]}
            status,after=self.subject["cases"].expected(case)
            self.assertEqual(status,0)
            self.assertEqual(bytes(after[-1]),ns.to_bytes(8,"little")+mult.to_bytes(8,"little"))
            for alignment in range(8):
                good=clockevent_observation(case,alignment,self.functions,self.subject)
                self.assertEqual(self.functions["validate_observation"](case,alignment,good,self.subject),
                                 80+alignment)
                for wrong in (-1,mask,False,float(status)):
                    with self.assertRaises(AssertionError):
                        self.functions["validate_observation"](case,alignment,dict(good,result=wrong),self.subject)
        words=[(1<<63)+7001,(1<<32)+7,(1<<32),(1<<32)]
        case={"id":"raw-words","entry":CLOCKEVENT_EXPORTS[1],"output_index":4,
              "args":[*words,bytearray(b"\xa5"*16)]}
        good=clockevent_observation(case,7,self.functions,self.subject)
        for index in range(4):
            changed=list(case["args"]);changed[index]&=(1<<32)-1
            with self.assertRaises(AssertionError):
                self.functions["validate_observation"](case,7,
                    dict(good,arguments=self.functions["encoded_arguments"](changed)),self.subject)
        for truthy in (1,2,1<<32,1<<63,mask):
            case={"id":"full-ismax","entry":CLOCKEVENT_EXPORTS[1],"output_index":4,
                  "args":[7001,7,0,truthy,bytearray(b"\x96"*16)]}
            status,after=self.subject["cases"].expected(case)
            self.assertEqual(status,0)
            self.assertEqual(bytes(after[-1]),(1000).to_bytes(8,"little")+(7).to_bytes(8,"little"))

    def test_actual_clockevent_observer_rejects_field_guard_address_and_error_drift(self):
        for entry in CLOCKEVENT_EXPORTS:
            for length,shift in ((0,0),(15,0),(16,0),(16,64),(17,0)):
                words=[7001,7,shift]+([1] if entry==CLOCKEVENT_EXPORTS[1] else [])
                case={"id":"clockevent-geometry","entry":entry,"output_index":len(words),
                      "args":[*words,bytearray(b"\x96"*length)]}
                status,after=self.subject["cases"].expected(case)
                if length!=16 or shift==64:
                    self.assertEqual(status,(1<<64)-22)
                    self.assertEqual(after,case["args"])
                for alignment in range(8):
                    good=clockevent_observation(case,alignment,self.functions,self.subject)
                    self.functions["validate_observation"](case,alignment,good,self.subject)
                    root=good["roots"][0]
                    initial=bytes.fromhex(root["before_hex"]);output=bytes.fromhex(root["after_hex"])
                    variants=[]
                    for position in {0,31+alignment,len(output)-1,
                                     min(32+alignment,len(output)-1),
                                     min(40+alignment,len(output)-1),
                                     min(47+alignment,len(output)-1)}:
                        bad=bytearray(output);bad[position]^=1
                        variants.append(dict(root,after_hex=bad.hex()))
                    bad=bytearray(initial);bad[-1]^=1
                    variants.extend((dict(root,before_hex=bad.hex()),
                                     dict(root,index=case["output_index"]-1),
                                     dict(root,address=root["address"]+1),
                                     dict(root,allocation_address=-1),
                                     dict(root,address=(1<<64)+root["address"])))
                    for changed in variants:
                        with self.assertRaises(AssertionError):
                            self.functions["validate_observation"](case,alignment,
                                dict(good,roots=[changed]),self.subject)
                    for changed in (dict(good,roots=[]),dict(good,roots=[root,root]),
                                    dict(good,alignment=(alignment+1)%8)):
                        with self.assertRaises(AssertionError):
                            self.functions["validate_observation"](case,alignment,changed,self.subject)
        self.assertEqual(ACTUAL_EXECUTION_EVENTS,[])

    def test_actual_clockevent_all_machine_functions_and_five_six_word_marshal_unchanged(self):
        old_nodes=[node for node in ast.parse(self.ancestor).body
                   if isinstance(node,(ast.FunctionDef,ast.ClassDef))]
        for node in old_nodes:
            if node.name not in {"source_paths","campaign_alignments"}:
                self.assertEqual(complete_block(self.current,node.name),
                                 complete_block(self.ancestor,node.name),node.name)
        self.assertEqual(len(old_nodes),len([node for node in ast.parse(self.current).body
                                             if isinstance(node,(ast.FunctionDef,ast.ClassDef))]))
        for name in ("run_host","verify_host","loaded_exports","GuardedRoot","validate_observation",
                     "inspect_object","text_binding","measure_stack","build","verify_build"):
            self.assertEqual(complete_block(self.current,name),complete_block(self.ancestor,name))
        self.assertEqual([sum(2 if code in (6,7) else 1 for code in row["parameter_codes"])
                          for row in self.subject["exports"]],[5,6])
        self.assertEqual([[i for i,code in enumerate(row["parameter_codes"]) if code in (6,7)]
                          for row in self.subject["exports"]],[[3],[4]])
        self.assertIn("function.restype = ctypes.c_uint64",complete_block(self.current,"loaded_exports"))
        self.assertNotIn("ctypes.c_bool",self.current)
        self.assertEqual(check_gnu_link_command_contract(self.helper.decode())["recorded_argument_count"],10)

    def test_actual_clockevent_ninth_launcher_and_complete_original_list_collection(self):
        current=restore_nsecs_if_current((ROOT/CYC_LAUNCHER).read_text())
        parent=restore_limits_text(current,CLOCKEVENT_LAUNCHER_EDITS,
                                   CLOCKEVENT_LAUNCHER_GIT,LIMITS_LAUNCHER_GIT)
        self.assertEqual(parent,(ROOT/CLOCKEVENT_LAUNCHER_PARENT).read_text())
        old,new=literal_assignment(parent,"COMPONENTS"),literal_assignment(current,"COMPONENTS")
        self.assertEqual({name:new[name] for name in old},old)
        self.assertEqual(set(new)-set(old),{CLOCKEVENT_COMPONENT})
        config=new[CLOCKEVENT_COMPONENT]
        self.assertEqual(config,CLOCKEVENT_LAUNCHER_CONFIG)
        self.assertEqual((len(config["input_paths"]),config["expected_tests"],config["expected_vectors"]),
                         (23,19,7278))
        old_pins,new_pins=literal_assignment(parent,"SOURCE_PIN_TABLE"),literal_assignment(current,"SOURCE_PIN_TABLE")
        self.assertEqual({name:new_pins[name] for name in old_pins},old_pins)
        self.assertEqual((len(old_pins),len(new_pins)),(131,143))
        self.assertEqual(sum(row["expected_tests"] for row in new.values()),165)
        self.assertEqual(sum(row["expected_vectors"] for row in new.values()),72550)
        for name in ("under","identity","emit_json","require_root_output","read_inputs","inventory",
                     "copy_stage","exact_tests","mult_shift_evidence","limits_evidence","main"):
            self.assertEqual(complete_block(current,name),complete_block(parent,name))
        body=complete_block(current,"run_controls")
        for edit in reversed(CLOCKEVENT_LAUNCHER_EDITS):
            if edit["new"] in body:
                body=body.replace(edit["new"],edit["old"],1)
        self.assertEqual(body,complete_block(parent,"run_controls"))
        collector=ast.parse(complete_block(current,"clockevent_evidence")).body[0]
        namespace={}
        exec(compile(ast.Module(body=[collector],type_ignores=[]),
                     "clockevent-original-list-collection.pure-control","exec"),namespace)
        wide=[{"word":(1<<64)-1,"full_hex":"ffffffffffffffff0100000000000000"}]
        keys=("CORPUS_OBSERVATIONS","GOLDEN_OBSERVATIONS","MUTANT_OBSERVATIONS",
              "DIVIDER_OBSERVATIONS","PROPERTY_OBSERVATIONS","PARSER_OBSERVATIONS")
        model={key:copy.deepcopy(wide) for key in keys}
        spaces={config["tests"][0][0]:model}
        class OriginalCounter:
            COUNTERS={"calls":7278,"instructions":(1<<64)-1}
        vectors,evidence,counters=namespace["clockevent_evidence"](spaces,config,OriginalCounter)
        self.assertIs(vectors,model["CORPUS_OBSERVATIONS"])
        for field,key in zip(("goldens","mutants","divider","properties","parser"),keys[1:]):
            self.assertIs(evidence[field],model[key])
        self.assertEqual(counters,OriginalCounter.COUNTERS)
        self.assertIsNot(counters,OriginalCounter.COUNTERS)
        self.assertEqual(model,{key:wide for key in keys})

    def test_actual_clockevent_launcher_exact23_inputs_and_source_stage_refusals(self):
        current=(ROOT/CYC_LAUNCHER).read_text()
        config=literal_assignment(current,"COMPONENTS")[CLOCKEVENT_COMPONENT]
        pins={name:literal_assignment(current,"SOURCE_PIN_TABLE")[name] for name in config["input_paths"]}
        self.assertEqual(pins,{name:CLOCKEVENT_SOURCE_PINS[name] for name in config["input_paths"]})
        functions=pure_leaf_entry_filesystem(current)
        with tempfile.TemporaryDirectory(prefix="clockevent-entry-",dir=OUTPUT) as folder:
            base=Path(folder).resolve()
            before,buffers=functions["read_inputs"](ROOT,pins)
            stage=base/"HeptaKernel"
            staged=functions["copy_stage"](ROOT,stage,before,buffers,pins)
            self.assertEqual(functions["inventory"](stage,pins),set(pins))
            self.assertEqual({name:{key:row[key] for key in ("bytes","sha256","git_blob","mode")}
                              for name,row in staged.items()},pins)
            for path,class_name,count in config["tests"]:
                self.assertEqual(len(functions["exact_tests"](buffers[path],class_name,count)),19)
            victim=stage/"src/linux_clockevent_delta2ns_v1.hepta"
            raw=victim.read_bytes();victim.write_bytes(raw+b"\n")
            with self.assertRaises(ValueError):
                functions["read_inputs"](stage,pins)
            victim.write_bytes(raw);victim.chmod(0o600)
            with self.assertRaises(ValueError):
                functions["read_inputs"](stage,pins)
            victim.chmod(0o644)
            extra=stage/"undeclared";extra.write_bytes(b"x")
            with self.assertRaises(ValueError):
                functions["inventory"](stage,pins)
            extra.unlink()
            self.assertEqual(set(functions["read_inputs"](stage,pins)[0]),set(pins))
        self.assertEqual(ACTUAL_EXECUTION_EVENTS,[])

    def test_actual_clockevent_make_workflow_inverse_and_segment_aware_closure(self):
        make=restore_nsecs_if_current((ROOT/"tools/linux_time64_native.mk").read_text())
        workflow=restore_nsecs_if_current((ROOT/".github/workflows/native-linux-time64-values-v1.yml").read_text())
        old_make=restore_limits_text(make,CLOCKEVENT_MAKE_EDITS,CLOCKEVENT_MAKE_GIT,LIMITS_MAKE_GIT)
        old_workflow=restore_limits_text(workflow,CLOCKEVENT_WORKFLOW_EDITS,
                                        CLOCKEVENT_WORKFLOW_GIT,LIMITS_WORKFLOW_GIT)
        recipe=('test-linux-time64-clockevent_delta2ns-source:\n'
                '\t$(call time64_alias_logged,clockevent-delta2ns-source,tools/run_linux_ktime_leaf_checks.py'
                ' --component clockevent_delta2ns --output "$(TIME64_NATIVE_WORK)/clockevent-delta2ns-source")\n')
        self.assertEqual(make.count(recipe),1)
        self.assertEqual(make[make.index("build-linux-time64-native:\n"):],
                         old_make[old_make.index("build-linux-time64-native:\n"):])
        self.assertEqual(make[make.index("define time64_alias_logged\n"):make.index("\nendef")],
                         old_make[old_make.index("define time64_alias_logged\n"):old_make.index("\nendef")])
        new_patterns=[]
        for event in ("push","pull_request"):
            patterns=clock_workflow_patterns(workflow,event)
            previous=clock_workflow_patterns(old_workflow,event)
            additions=[name for name in patterns if name not in previous]
            self.assertEqual(len(additions),9)
            self.assertEqual([name for name in patterns if name not in additions],previous)
            new_patterns.append(additions)
            for relative in {path.relative_to(ROOT).as_posix() for path in clockevent_inputs()}:
                self.assertTrue(any(github_path_pattern(relative,pattern) for pattern in patterns),
                                (event,relative))
        self.assertEqual(*new_patterns)
        self.assertFalse(github_path_pattern("tests/a/b.py","tests/*"))
        self.assertTrue(github_path_pattern("tests/a/b.py","tests/**"))
        self.assertEqual(workflow.count(", clockevent_delta2ns]"),1)
        self.assertEqual(workflow[workflow.index("\npermissions:\n"):].replace(
            ", clockevent_delta2ns]","]",1),old_workflow[old_workflow.index("\npermissions:\n"):])
        self.assertEqual(ACTUAL_EXECUTION_EVENTS,[])

    def test_actual_clockevent_exact29_parent_sources_and_original_corpus_mapping(self):
        for relative,pin in (CLOCKEVENT_SOURCE_PINS|CLOCKEVENT_CURRENT_FILES).items():
            path=ROOT/relative;raw=path.read_bytes()
            self.assertEqual({"bytes":len(raw),"sha256":static.sha(raw),"git_blob":static.git_blob(raw),
                              "mode":stat.S_IMODE(path.stat().st_mode)},pin,relative)
        self.assertEqual(len(CLOCKEVENT_SOURCE_PINS),29)
        self.assertEqual(static.git_blob((ROOT/CLOCKEVENT_CONTROL_PARENT).read_bytes()),
                         CLOCKEVENT_CONTROL_PARENT_GIT)
        self.assertEqual(static.git_blob((ROOT/CLOCKEVENT_LAUNCHER_PARENT).read_bytes()),LIMITS_LAUNCHER_GIT)
        self.assertEqual((len(limits_inputs()),len(clockevent_inputs())),(196,217))
        import linux_clockevent_delta2ns_v1_cases as original_cases
        import linux_clockevent_delta2ns_v1_reference as original_reference
        original=original_cases.cases()
        self.assertEqual(len(original),len(self.rows))
        for initial,row in zip(original,self.rows):
            self.assertEqual(set(row),set(initial)|{"entry","args","output_index"})
            self.assertEqual({name:row[name] for name in initial},initial)
            self.assertEqual((row["entry"],row["args"][:-1],len(row["args"][-1])),
                             (initial["export"],list(initial["values"]),initial["output_length"]))
            self.assertEqual(row["output_index"],3 if row["entry"]==CLOCKEVENT_EXPORTS[0] else 4)
            before=self.functions["encoded_arguments"](row["args"])
            status,after=self.subject["cases"].expected(row)
            expected,payload=original_reference.evaluate(initial["export"],tuple(initial["values"]),
                                                          initial["output_length"])
            self.assertEqual(status,expected)
            self.assertEqual(bytes(after[-1]),bytes(row["args"][-1]) if payload is None else payload)
            self.assertEqual(after[:-1],row["args"][:-1])
            self.assertEqual(self.functions["encoded_arguments"](row["args"]),before)
        adapter=(ROOT/"tests/linux_clockevent_delta2ns_native_cases.py").read_text()
        self.assertIn("source_reference.evaluate(",complete_block(adapter,"expected"))
        self.assertIn("source_cases.cases()",complete_block(adapter,"selected_cases"))
        self.assertNotIn("linux_time64_native",adapter)
        self.assertEqual(ACTUAL_EXECUTION_EVENTS,[])

# End current clockevent integration.


# Begin current supplied-HZ nsecs integration; full clockevent ancestors are explicit data.
NSECS_COMPONENT = "nsecs_to_jiffies_hz"
NSECS_CONTROL_PARENT = "tests/fixtures/linux_nsecs_to_jiffies_hz_native_integration/test_linux_time64_native_static.clockevent.py.txt"
NSECS_CONTROL_PARENT_GIT = "415090807238e51513ae08f3630648a58a844329"
NSECS_LAUNCHER_PARENT = "tests/fixtures/linux_nsecs_to_jiffies_hz_native_integration/run_linux_ktime_leaf_checks.clockevent.py.txt"
NSECS_BLOCK_START = "\n# Begin current supplied-HZ nsecs integration; full clockevent ancestors are explicit data.\n"
NSECS_BLOCK_END = "# End current supplied-HZ nsecs integration.\n\n"
NSECS_EXPORTS = ("native_linux_nsecs_to_jiffies64_hz_v1", "native_linux_nsecs_to_jiffies_hz_v1")
NSECS_INPUT_COUNT = 240
NSECS_PRIOR_INPUT_COUNT = 217
NSECS_PRIOR_METHOD_COUNT = 114
NSECS_PRIOR_COMPONENT_COUNT = 17
NSECS_LAUNCHER_TOTAL_PINS = 159
NSECS_LAUNCHER_TOTAL_TESTS = 186
NSECS_LAUNCHER_TOTAL_VECTORS = 87378
NSECS_PRIOR_CLASSES = ("StaticAdmissionControls", "ThreeLeafIntegrationControls", "ClocksourceIntegrationControls", "Cyc2nsIntegrationControls", "MultShiftIntegrationControls", "LimitsIntegrationControls", "ClockeventIntegrationControls")
NSECS_NATIVE_GIT = "37f22aa8a2dc3b56d7ab7691b0bf8def1c8d40c9"
NSECS_PARENT_NATIVE_GIT = "bb3528ef754a086c5851d4cb9f6e7cbbe47b35b9"
NSECS_NATIVE_EDITS = json.loads(r"""[
  {
    "label": "component-stem",
    "old": "    \"clocksource_limits\": \"linux_clocksource_limits_v1\",\n",
    "new": "    \"clocksource_limits\": \"linux_clocksource_limits_v1\",\n    \"nsecs_to_jiffies_hz\": \"linux_nsecs_to_jiffies_hz_v1\",\n",
    "count": 1,
    "position": 2026
  },
  {
    "label": "native-cases-and-reference-adapter",
    "old": "    \"clocksource_limits\": (\"linux_clocksource_limits_native_cases\", \"linux_clocksource_limits_native_cases\"),\n",
    "new": "    \"clocksource_limits\": (\"linux_clocksource_limits_native_cases\", \"linux_clocksource_limits_native_cases\"),\n    \"nsecs_to_jiffies_hz\": (\"linux_nsecs_to_jiffies_hz_native_cases\", \"linux_nsecs_to_jiffies_hz_native_cases\"),\n",
    "count": 1,
    "position": 2968
  },
  {
    "label": "all-author-data-pins",
    "old": "    if subject[\"name\"] == \"clocksource_limits\":\n        paths.update(subject[\"cases\"].author_data_paths(ROOT, component=subject[\"name\"]))\n",
    "new": "    if subject[\"name\"] == \"clocksource_limits\":\n        paths.update(subject[\"cases\"].author_data_paths(ROOT, component=subject[\"name\"]))\n    if subject[\"name\"] == \"nsecs_to_jiffies_hz\":\n        paths.update(subject[\"cases\"].author_data_paths(ROOT, component=subject[\"name\"]))\n",
    "count": 1,
    "position": 18844
  },
  {
    "label": "eight-byte-offsets",
    "old": "def campaign_alignments(subject):\n",
    "new": "def campaign_alignments(subject):\n    if subject.get(\"name\") == \"nsecs_to_jiffies_hz\":\n        return (0, 1, 2, 3, 4, 5, 6, 7)\n",
    "count": 1,
    "position": 39732
  }
]""")
NSECS_LAUNCHER_GIT = "069906751ead2313303f0f7aa0b102e2b3920b5b"
NSECS_PARENT_LAUNCHER_GIT = "bcb54c934822b86a8241ae82eaa7c32129733a3a"
NSECS_LAUNCHER_EDITS = json.loads(r"""[
  {
    "label": "tenth isolated source branch",
    "old": "COMPONENTS = {\n  \"ktime_order\": {\n    \"tests\": [\n      [\n        \"tests/test_linux_ktime_order_v1_models.py\",\n        \"KtimeOrderTests\",\n        19\n      ]\n    ],\n    \"expected_vectors\": 8475,\n    \"text_module\": \"linux_ktime_order_v1_text\",\n    \"evidence_env\": \"\",\n    \"evidence_kind\": \"EVIDENCE\",\n    \"input_paths\": [\n      \"compatibility/hia-link-disjoint-toolchain-lock.json\",\n      \"compatibility/native-linux-jiffies64-v1-abi.json\",\n      \"compatibility/native-linux-ktime-order-v1-abi.json\",\n      \"compatibility/native-linux-ktime-order-v1-linux-source-lock.json\",\n      \"docs/native-linux-ktime-order-v1.md\",\n      \"src/linux_ktime_order_v1.hepta\",\n      \"src/linux_time64_values_v1.hepta\",\n      \"tests/linux_ktime_order_v1_cases.py\",\n      \"tests/linux_ktime_order_v1_reference.py\",\n      \"tests/linux_ktime_order_v1_text.py\",\n      \"tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_units_locked/include/linux/ktime.h\",\n      \"tests/linux_reference/ktime_units_locked/include/linux/types.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h\",\n      \"tests/test_linux_ktime_order_v1_models.py\",\n      \"tools/author_linux_ktime_order_v1.py\"\n    ],\n    \"expected_tests\": 19\n  },\n  \"ktime_set\": {\n    \"tests\": [\n      [\n        \"tests/test_linux_ktime_set_v1.py\",\n        \"KtimeSetTests\",\n        14\n      ]\n    ],\n    \"expected_vectors\": 9498,\n    \"text_module\": \"linux_ktime_set_v1_text\",\n    \"evidence_env\": \"\",\n    \"evidence_kind\": \"EVIDENCE\",\n    \"input_paths\": [\n      \"compatibility/hia-link-disjoint-toolchain-lock.json\",\n      \"compatibility/native-linux-ktime-set-v1-abi.json\",\n      \"compatibility/native-linux-ktime-set-v1-linux-source-lock.json\",\n      \"docs/native-linux-ktime-set-v1.md\",\n      \"src/linux_ktime_order_v1.hepta\",\n      \"src/linux_ktime_set_v1.hepta\",\n      \"tests/fixtures/linux_ktime_units_v1/generate_hia_selfhost.py.txt\",\n      \"tests/fixtures/linux_ktime_units_v1/hia_selfhost_signed.py.txt\",\n      \"tests/linux_ktime_set_v1_cases.py\",\n      \"tests/linux_ktime_set_v1_reference.py\",\n      \"tests/linux_ktime_set_v1_text.py\",\n      \"tests/linux_reference/ktime_delta_locked/Documentation/atomic_t.txt\",\n      \"tests/linux_reference/ktime_delta_locked/Makefile\",\n      \"tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_units_locked/include/linux/ktime.h\",\n      \"tests/linux_reference/ktime_units_locked/include/linux/types.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h\",\n      \"tests/linux_reference/ktime_units_locked/include/vdso/time64.h\",\n      \"tests/linux_reference/time64_locked/include/linux/time64.h\",\n      \"tests/test_linux_ktime_set_v1.py\",\n      \"tools/author_linux_ktime_set_v1.py\"\n    ],\n    \"expected_tests\": 14\n  },\n  \"ktime_add_safe\": {\n    \"tests\": [\n      [\n        \"tests/test_linux_ktime_add_safe_v1.py\",\n        \"KtimeAddSafeTests\",\n        14\n      ]\n    ],\n    \"expected_vectors\": 12033,\n    \"text_module\": \"linux_ktime_add_safe_v1_text\",\n    \"evidence_env\": \"HEPTA_KTIME_ADD_SAFE_EVIDENCE\",\n    \"evidence_kind\": \"EVIDENCE\",\n    \"input_paths\": [\n      \"compatibility/hia-link-disjoint-toolchain-lock.json\",\n      \"compatibility/native-linux-ktime-add-safe-v1-abi.json\",\n      \"compatibility/native-linux-ktime-add-safe-v1-linux-source-lock.json\",\n      \"docs/native-linux-ktime-add-safe-v1.md\",\n      \"src/linux_ktime_add_safe_v1.hepta\",\n      \"src/linux_ktime_order_v1.hepta\",\n      \"tests/fixtures/linux_ktime_units_v1/generate_hia_selfhost.py.txt\",\n      \"tests/fixtures/linux_ktime_units_v1/hia_selfhost_signed.py.txt\",\n      \"tests/linux_ktime_add_safe_v1_cases.py\",\n      \"tests/linux_ktime_add_safe_v1_reference.py\",\n      \"tests/linux_ktime_add_safe_v1_text.py\",\n      \"tests/linux_reference/ktime_add_safe_locked/kernel/time/hrtimer.c\",\n      \"tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_units_locked/include/linux/ktime.h\",\n      \"tests/linux_reference/ktime_units_locked/include/linux/types.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h\",\n      \"tests/linux_reference/ktime_units_locked/include/vdso/time64.h\",\n      \"tests/linux_reference/time64_locked/include/linux/time64.h\",\n      \"tests/test_linux_ktime_add_safe_v1.py\",\n      \"tools/author_linux_ktime_add_safe_v1.py\"\n    ],\n    \"expected_tests\": 14\n  },\n  \"ktime_delta\": {\n    \"tests\": [\n      [\n        \"tests/test_author_linux_ktime_delta_v1.py\",\n        \"DeltaSource\",\n        12\n      ],\n      [\n        \"tests/test_linux_ktime_delta_v1_models.py\",\n        \"DeltaModels\",\n        14\n      ]\n    ],\n    \"expected_vectors\": 3314,\n    \"text_module\": \"\",\n    \"evidence_env\": \"\",\n    \"evidence_kind\": \"delta_globals\",\n    \"input_paths\": [\n      \"compatibility/hia-link-disjoint-toolchain-lock.json\",\n      \"compatibility/native-linux-ktime-delta-v1-abi.json\",\n      \"compatibility/native-linux-ktime-delta-v1-linux-source-lock.json\",\n      \"compatibility/native-linux-ktime-units-v1-abi.json\",\n      \"docs/native-linux-ktime-delta-v1.md\",\n      \"src/linux_ktime_delta_v1.hepta\",\n      \"src/linux_ktime_units_v1.hepta\",\n      \"tests/fixtures/linux_ktime_delta_v1/generate_hia_selfhost.py.txt\",\n      \"tests/fixtures/linux_ktime_delta_v1/hia_selfhost_signed.py.txt\",\n      \"tests/fixtures/linux_ktime_delta_v1/units_interpreter.py.txt\",\n      \"tests/linux_ktime_delta_v1_cases.py\",\n      \"tests/linux_ktime_delta_v1_interpreter.py\",\n      \"tests/linux_ktime_delta_v1_reference.py\",\n      \"tests/linux_reference/ktime_delta_locked/Documentation/atomic_t.txt\",\n      \"tests/linux_reference/ktime_delta_locked/Documentation/core-api/wrappers/atomic_t.rst\",\n      \"tests/linux_reference/ktime_delta_locked/Makefile\",\n      \"tests/linux_reference/ktime_delta_locked/arch/x86/include/uapi/asm/bitsperlong.h\",\n      \"tests/linux_reference/ktime_delta_locked/include/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/ktime_delta_locked/include/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_delta_locked/include/linux/ktime.h\",\n      \"tests/linux_reference/ktime_delta_locked/include/linux/types.h\",\n      \"tests/linux_reference/ktime_delta_locked/include/uapi/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/ktime_delta_locked/include/uapi/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_delta_locked/include/uapi/linux/types.h\",\n      \"tests/linux_reference/ktime_delta_locked/include/vdso/time64.h\",\n      \"tests/test_author_linux_ktime_delta_v1.py\",\n      \"tests/test_linux_ktime_delta_v1_models.py\",\n      \"tools/author_linux_ktime_delta_v1.py\"\n    ],\n    \"expected_tests\": 26\n  },\n  \"clocksource_delta\": {\n    \"tests\": [\n      [\n        \"tests/test_linux_clocksource_delta_v1.py\",\n        \"ClocksourceDeltaTests\",\n        9\n      ]\n    ],\n    \"expected_vectors\": 19900,\n    \"text_module\": \"linux_clocksource_delta_v1_text\",\n    \"evidence_env\": \"\",\n    \"evidence_kind\": \"EVIDENCE\",\n    \"input_paths\": [\n      \"compatibility/hia-link-disjoint-toolchain-lock.json\",\n      \"compatibility/native-linux-clocksource-delta-v1-abi.json\",\n      \"compatibility/native-linux-clocksource-delta-v1-linux-source-lock.json\",\n      \"docs/native-linux-clocksource-delta-v1.md\",\n      \"src/linux_clocksource_delta_v1.hepta\",\n      \"src/linux_ktime_order_v1.hepta\",\n      \"tests/fixtures/linux_ktime_units_v1/generate_hia_selfhost.py.txt\",\n      \"tests/fixtures/linux_ktime_units_v1/hia_selfhost_signed.py.txt\",\n      \"tests/linux_clocksource_delta_v1_cases.py\",\n      \"tests/linux_clocksource_delta_v1_reference.py\",\n      \"tests/linux_clocksource_delta_v1_text.py\",\n      \"tests/linux_reference/clocksource_delta_locked/kernel/time/timekeeping_internal.h\",\n      \"tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_units_locked/include/linux/types.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h\",\n      \"tests/test_linux_clocksource_delta_v1.py\",\n      \"tools/author_linux_clocksource_delta_v1.py\"\n    ],\n    \"expected_tests\": 9\n  },\n  \"clocksource_cyc2ns\": {\n    \"tests\": [\n      [\n        \"tests/test_linux_clocksource_cyc2ns_v1.py\",\n        \"ClocksourceCyc2nsTests\",\n        14\n      ]\n    ],\n    \"expected_vectors\": 4964,\n    \"text_module\": \"linux_clocksource_cyc2ns_v1_text\",\n    \"evidence_env\": \"\",\n    \"evidence_kind\": \"EVIDENCE\",\n    \"input_paths\": [\n      \"compatibility/hia-link-disjoint-toolchain-lock.json\",\n      \"compatibility/native-linux-clocksource-cyc2ns-v1-abi.json\",\n      \"compatibility/native-linux-clocksource-cyc2ns-v1-linux-source-lock.json\",\n      \"docs/native-linux-clocksource-cyc2ns-v1.md\",\n      \"src/linux_clocksource_cyc2ns_v1.hepta\",\n      \"src/linux_time64_values_v1.hepta\",\n      \"tests/fixtures/linux_ktime_units_v1/generate_hia_selfhost.py.txt\",\n      \"tests/fixtures/linux_ktime_units_v1/hia_selfhost_signed.py.txt\",\n      \"tests/linux_clocksource_cyc2ns_v1_cases.py\",\n      \"tests/linux_clocksource_cyc2ns_v1_reference.py\",\n      \"tests/linux_clocksource_cyc2ns_v1_text.py\",\n      \"tests/linux_clocksource_delta_v1_text.py\",\n      \"tests/linux_reference/clocksource_cyc2ns_locked/include/linux/clocksource.h\",\n      \"tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_units_locked/include/linux/types.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h\",\n      \"tests/test_linux_clocksource_cyc2ns_v1.py\",\n      \"tools/author_linux_clocksource_cyc2ns_v1.py\"\n    ],\n    \"expected_tests\": 14,\n    \"source_commit\": \"f955b63efb95b891090e258785383ce2fcad6728\"\n  },\n  \"clock_mult_shift\": {\n    \"tests\": [\n      [\n        \"tests/test_author_linux_clock_mult_shift_v1.py\",\n        \"ClockMultShiftAuthorControls\",\n        10\n      ],\n      [\n        \"tests/test_linux_clock_mult_shift_v1.py\",\n        \"ClockMultShiftControls\",\n        14\n      ]\n    ],\n    \"expected_vectors\": 2178,\n    \"text_module\": \"linux_clock_mult_shift_v1_text\",\n    \"evidence_env\": \"HEPTA_CLOCK_MULT_CONTROL_WORK\",\n    \"evidence_kind\": \"mult_shift_globals\",\n    \"input_paths\": [\n      \"compatibility/hia-link-disjoint-toolchain-lock.json\",\n      \"compatibility/native-linux-clock-mult-shift-v1-abi.json\",\n      \"compatibility/native-linux-clock-mult-shift-v1-linux-source-lock.json\",\n      \"compatibility/native-linux-clocksource-cyc2ns-v1-abi.json\",\n      \"docs/native-linux-clock-mult-shift-v1.md\",\n      \"src/linux_clock_mult_shift_v1.hepta\",\n      \"tests/fixtures/linux_clock_mult_shift_v1/linux_ktime_units_v1.hepta.txt\",\n      \"tests/linux_clock_mult_shift_v1_cases.py\",\n      \"tests/linux_clock_mult_shift_v1_reference.py\",\n      \"tests/linux_clock_mult_shift_v1_text.py\",\n      \"tests/linux_reference/clock_mult_shift_locked/arch/x86/include/asm/div64.h\",\n      \"tests/linux_reference/clock_mult_shift_locked/include/asm-generic/div64.h\",\n      \"tests/linux_reference/clock_mult_shift_locked/kernel/time/clocksource.c\",\n      \"tests/linux_reference/clocksource_cyc2ns_locked/include/linux/clocksource.h\",\n      \"tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_units_locked/include/linux/types.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h\",\n      \"tests/test_author_linux_clock_mult_shift_v1.py\",\n      \"tests/test_linux_clock_mult_shift_v1.py\",\n      \"tools/author_linux_clock_mult_shift_v1.py\"\n    ],\n    \"expected_tests\": 24,\n    \"source_commit\": \"af6e10858a9cce163da9afbdfb676c46fcf1adff\"\n  },\n  \"clocksource_limits\": {\n    \"tests\": [\n      [\n        \"tests/test_author_linux_clocksource_limits_v1.py\",\n        \"ClocksourceLimitsAuthorControls\",\n        10\n      ],\n      [\n        \"tests/test_linux_clocksource_limits_v1.py\",\n        \"ClocksourceLimitsControls\",\n        16\n      ]\n    ],\n    \"expected_vectors\": 4910,\n    \"text_module\": \"linux_clocksource_limits_v1_text\",\n    \"evidence_env\": \"HEPTA_CLOCK_LIMITS_CONTROL_WORK\",\n    \"evidence_kind\": \"limits_globals\",\n    \"input_paths\": [\n      \"compatibility/hia-link-disjoint-toolchain-lock.json\",\n      \"compatibility/native-linux-clocksource-limits-v1-abi.json\",\n      \"compatibility/native-linux-clocksource-limits-v1-linux-source-lock.json\",\n      \"docs/native-linux-clocksource-limits-v1-draft.md\",\n      \"docs/native-linux-clocksource-limits-v1-review.md\",\n      \"docs/native-linux-clocksource-limits-v1.md\",\n      \"src/linux_clocksource_limits_v1.hepta\",\n      \"tests/fixtures/linux_clocksource_limits_v1/candidate_author.py.txt\",\n      \"tests/fixtures/linux_clocksource_limits_v1/linux_clock_mult_shift_v1_text.py.txt\",\n      \"tests/fixtures/linux_clocksource_limits_v1/linux_ktime_units_v1.hepta.txt\",\n      \"tests/fixtures/linux_clocksource_limits_v1/literal_goldens.py.txt\",\n      \"tests/linux_clocksource_limits_v1_cases.py\",\n      \"tests/linux_clocksource_limits_v1_reference.py\",\n      \"tests/linux_clocksource_limits_v1_text.py\",\n      \"tests/linux_reference/clocksource_limits_locked/arch/x86/include/asm/div64.h\",\n      \"tests/linux_reference/clocksource_limits_locked/arch/x86/include/uapi/asm/bitsperlong.h\",\n      \"tests/linux_reference/clocksource_limits_locked/include/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/clocksource_limits_locked/include/asm-generic/div64.h\",\n      \"tests/linux_reference/clocksource_limits_locked/include/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/clocksource_limits_locked/include/linux/clocksource.h\",\n      \"tests/linux_reference/clocksource_limits_locked/include/linux/types.h\",\n      \"tests/linux_reference/clocksource_limits_locked/include/uapi/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/clocksource_limits_locked/include/uapi/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/clocksource_limits_locked/include/uapi/linux/types.h\",\n      \"tests/linux_reference/clocksource_limits_locked/kernel/time/clocksource.c\",\n      \"tests/test_author_linux_clocksource_limits_v1.py\",\n      \"tests/test_linux_clocksource_limits_v1.py\",\n      \"tools/author_linux_clocksource_limits_v1.py\"\n    ],\n    \"expected_tests\": 26,\n    \"source_commit\": \"4ef759d77e60c8cca551a38a84182d50e715d5a6\"\n  },\n  \"clockevent_delta2ns\": {\n    \"tests\": [\n      [\n        \"tests/test_linux_clockevent_delta2ns_v1.py\",\n        \"ClockeventDelta2nsControls\",\n        19\n      ]\n    ],\n    \"expected_vectors\": 7278,\n    \"text_module\": \"linux_clockevent_delta2ns_v1_text\",\n    \"evidence_env\": \"\",\n    \"evidence_kind\": \"clockevent_globals\",\n    \"input_paths\": [\n      \"compatibility/hia-link-disjoint-toolchain-lock.json\",\n      \"compatibility/native-linux-clockevent-delta2ns-v1-abi.json\",\n      \"compatibility/native-linux-clockevent-delta2ns-v1-linux-source-lock.json\",\n      \"src/linux_clock_mult_shift_v1.hepta\",\n      \"src/linux_clockevent_delta2ns_v1.hepta\",\n      \"tests/fixtures/linux_clockevent_delta2ns_v1/clock_mult_shift_text.parent.py.txt\",\n      \"tests/fixtures/linux_clockevent_delta2ns_v1/literal_goldens.py.txt\",\n      \"tests/linux_clockevent_delta2ns_v1_cases.py\",\n      \"tests/linux_clockevent_delta2ns_v1_reference.py\",\n      \"tests/linux_clockevent_delta2ns_v1_text.py\",\n      \"tests/linux_reference/clock_mult_shift_locked/arch/x86/include/asm/div64.h\",\n      \"tests/linux_reference/clock_mult_shift_locked/include/asm-generic/div64.h\",\n      \"tests/linux_reference/clockevent_delta2ns_locked/include/linux/clockchips.h\",\n      \"tests/linux_reference/clockevent_delta2ns_locked/kernel/time/clockevents.c\",\n      \"tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_units_locked/include/linux/types.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h\",\n      \"tests/test_linux_clockevent_delta2ns_v1.py\",\n      \"tools/author_linux_clockevent_delta2ns_v1.py\"\n    ],\n    \"expected_tests\": 19,\n    \"source_commit\": \"409d2744f1816f20276b6516d328558ab82154a5\"\n  }\n}",
    "new": "COMPONENTS = {\n  \"ktime_order\": {\n    \"tests\": [\n      [\n        \"tests/test_linux_ktime_order_v1_models.py\",\n        \"KtimeOrderTests\",\n        19\n      ]\n    ],\n    \"expected_vectors\": 8475,\n    \"text_module\": \"linux_ktime_order_v1_text\",\n    \"evidence_env\": \"\",\n    \"evidence_kind\": \"EVIDENCE\",\n    \"input_paths\": [\n      \"compatibility/hia-link-disjoint-toolchain-lock.json\",\n      \"compatibility/native-linux-jiffies64-v1-abi.json\",\n      \"compatibility/native-linux-ktime-order-v1-abi.json\",\n      \"compatibility/native-linux-ktime-order-v1-linux-source-lock.json\",\n      \"docs/native-linux-ktime-order-v1.md\",\n      \"src/linux_ktime_order_v1.hepta\",\n      \"src/linux_time64_values_v1.hepta\",\n      \"tests/linux_ktime_order_v1_cases.py\",\n      \"tests/linux_ktime_order_v1_reference.py\",\n      \"tests/linux_ktime_order_v1_text.py\",\n      \"tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_units_locked/include/linux/ktime.h\",\n      \"tests/linux_reference/ktime_units_locked/include/linux/types.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h\",\n      \"tests/test_linux_ktime_order_v1_models.py\",\n      \"tools/author_linux_ktime_order_v1.py\"\n    ],\n    \"expected_tests\": 19\n  },\n  \"ktime_set\": {\n    \"tests\": [\n      [\n        \"tests/test_linux_ktime_set_v1.py\",\n        \"KtimeSetTests\",\n        14\n      ]\n    ],\n    \"expected_vectors\": 9498,\n    \"text_module\": \"linux_ktime_set_v1_text\",\n    \"evidence_env\": \"\",\n    \"evidence_kind\": \"EVIDENCE\",\n    \"input_paths\": [\n      \"compatibility/hia-link-disjoint-toolchain-lock.json\",\n      \"compatibility/native-linux-ktime-set-v1-abi.json\",\n      \"compatibility/native-linux-ktime-set-v1-linux-source-lock.json\",\n      \"docs/native-linux-ktime-set-v1.md\",\n      \"src/linux_ktime_order_v1.hepta\",\n      \"src/linux_ktime_set_v1.hepta\",\n      \"tests/fixtures/linux_ktime_units_v1/generate_hia_selfhost.py.txt\",\n      \"tests/fixtures/linux_ktime_units_v1/hia_selfhost_signed.py.txt\",\n      \"tests/linux_ktime_set_v1_cases.py\",\n      \"tests/linux_ktime_set_v1_reference.py\",\n      \"tests/linux_ktime_set_v1_text.py\",\n      \"tests/linux_reference/ktime_delta_locked/Documentation/atomic_t.txt\",\n      \"tests/linux_reference/ktime_delta_locked/Makefile\",\n      \"tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_units_locked/include/linux/ktime.h\",\n      \"tests/linux_reference/ktime_units_locked/include/linux/types.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h\",\n      \"tests/linux_reference/ktime_units_locked/include/vdso/time64.h\",\n      \"tests/linux_reference/time64_locked/include/linux/time64.h\",\n      \"tests/test_linux_ktime_set_v1.py\",\n      \"tools/author_linux_ktime_set_v1.py\"\n    ],\n    \"expected_tests\": 14\n  },\n  \"ktime_add_safe\": {\n    \"tests\": [\n      [\n        \"tests/test_linux_ktime_add_safe_v1.py\",\n        \"KtimeAddSafeTests\",\n        14\n      ]\n    ],\n    \"expected_vectors\": 12033,\n    \"text_module\": \"linux_ktime_add_safe_v1_text\",\n    \"evidence_env\": \"HEPTA_KTIME_ADD_SAFE_EVIDENCE\",\n    \"evidence_kind\": \"EVIDENCE\",\n    \"input_paths\": [\n      \"compatibility/hia-link-disjoint-toolchain-lock.json\",\n      \"compatibility/native-linux-ktime-add-safe-v1-abi.json\",\n      \"compatibility/native-linux-ktime-add-safe-v1-linux-source-lock.json\",\n      \"docs/native-linux-ktime-add-safe-v1.md\",\n      \"src/linux_ktime_add_safe_v1.hepta\",\n      \"src/linux_ktime_order_v1.hepta\",\n      \"tests/fixtures/linux_ktime_units_v1/generate_hia_selfhost.py.txt\",\n      \"tests/fixtures/linux_ktime_units_v1/hia_selfhost_signed.py.txt\",\n      \"tests/linux_ktime_add_safe_v1_cases.py\",\n      \"tests/linux_ktime_add_safe_v1_reference.py\",\n      \"tests/linux_ktime_add_safe_v1_text.py\",\n      \"tests/linux_reference/ktime_add_safe_locked/kernel/time/hrtimer.c\",\n      \"tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_units_locked/include/linux/ktime.h\",\n      \"tests/linux_reference/ktime_units_locked/include/linux/types.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h\",\n      \"tests/linux_reference/ktime_units_locked/include/vdso/time64.h\",\n      \"tests/linux_reference/time64_locked/include/linux/time64.h\",\n      \"tests/test_linux_ktime_add_safe_v1.py\",\n      \"tools/author_linux_ktime_add_safe_v1.py\"\n    ],\n    \"expected_tests\": 14\n  },\n  \"ktime_delta\": {\n    \"tests\": [\n      [\n        \"tests/test_author_linux_ktime_delta_v1.py\",\n        \"DeltaSource\",\n        12\n      ],\n      [\n        \"tests/test_linux_ktime_delta_v1_models.py\",\n        \"DeltaModels\",\n        14\n      ]\n    ],\n    \"expected_vectors\": 3314,\n    \"text_module\": \"\",\n    \"evidence_env\": \"\",\n    \"evidence_kind\": \"delta_globals\",\n    \"input_paths\": [\n      \"compatibility/hia-link-disjoint-toolchain-lock.json\",\n      \"compatibility/native-linux-ktime-delta-v1-abi.json\",\n      \"compatibility/native-linux-ktime-delta-v1-linux-source-lock.json\",\n      \"compatibility/native-linux-ktime-units-v1-abi.json\",\n      \"docs/native-linux-ktime-delta-v1.md\",\n      \"src/linux_ktime_delta_v1.hepta\",\n      \"src/linux_ktime_units_v1.hepta\",\n      \"tests/fixtures/linux_ktime_delta_v1/generate_hia_selfhost.py.txt\",\n      \"tests/fixtures/linux_ktime_delta_v1/hia_selfhost_signed.py.txt\",\n      \"tests/fixtures/linux_ktime_delta_v1/units_interpreter.py.txt\",\n      \"tests/linux_ktime_delta_v1_cases.py\",\n      \"tests/linux_ktime_delta_v1_interpreter.py\",\n      \"tests/linux_ktime_delta_v1_reference.py\",\n      \"tests/linux_reference/ktime_delta_locked/Documentation/atomic_t.txt\",\n      \"tests/linux_reference/ktime_delta_locked/Documentation/core-api/wrappers/atomic_t.rst\",\n      \"tests/linux_reference/ktime_delta_locked/Makefile\",\n      \"tests/linux_reference/ktime_delta_locked/arch/x86/include/uapi/asm/bitsperlong.h\",\n      \"tests/linux_reference/ktime_delta_locked/include/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/ktime_delta_locked/include/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_delta_locked/include/linux/ktime.h\",\n      \"tests/linux_reference/ktime_delta_locked/include/linux/types.h\",\n      \"tests/linux_reference/ktime_delta_locked/include/uapi/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/ktime_delta_locked/include/uapi/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_delta_locked/include/uapi/linux/types.h\",\n      \"tests/linux_reference/ktime_delta_locked/include/vdso/time64.h\",\n      \"tests/test_author_linux_ktime_delta_v1.py\",\n      \"tests/test_linux_ktime_delta_v1_models.py\",\n      \"tools/author_linux_ktime_delta_v1.py\"\n    ],\n    \"expected_tests\": 26\n  },\n  \"clocksource_delta\": {\n    \"tests\": [\n      [\n        \"tests/test_linux_clocksource_delta_v1.py\",\n        \"ClocksourceDeltaTests\",\n        9\n      ]\n    ],\n    \"expected_vectors\": 19900,\n    \"text_module\": \"linux_clocksource_delta_v1_text\",\n    \"evidence_env\": \"\",\n    \"evidence_kind\": \"EVIDENCE\",\n    \"input_paths\": [\n      \"compatibility/hia-link-disjoint-toolchain-lock.json\",\n      \"compatibility/native-linux-clocksource-delta-v1-abi.json\",\n      \"compatibility/native-linux-clocksource-delta-v1-linux-source-lock.json\",\n      \"docs/native-linux-clocksource-delta-v1.md\",\n      \"src/linux_clocksource_delta_v1.hepta\",\n      \"src/linux_ktime_order_v1.hepta\",\n      \"tests/fixtures/linux_ktime_units_v1/generate_hia_selfhost.py.txt\",\n      \"tests/fixtures/linux_ktime_units_v1/hia_selfhost_signed.py.txt\",\n      \"tests/linux_clocksource_delta_v1_cases.py\",\n      \"tests/linux_clocksource_delta_v1_reference.py\",\n      \"tests/linux_clocksource_delta_v1_text.py\",\n      \"tests/linux_reference/clocksource_delta_locked/kernel/time/timekeeping_internal.h\",\n      \"tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_units_locked/include/linux/types.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h\",\n      \"tests/test_linux_clocksource_delta_v1.py\",\n      \"tools/author_linux_clocksource_delta_v1.py\"\n    ],\n    \"expected_tests\": 9\n  },\n  \"clocksource_cyc2ns\": {\n    \"tests\": [\n      [\n        \"tests/test_linux_clocksource_cyc2ns_v1.py\",\n        \"ClocksourceCyc2nsTests\",\n        14\n      ]\n    ],\n    \"expected_vectors\": 4964,\n    \"text_module\": \"linux_clocksource_cyc2ns_v1_text\",\n    \"evidence_env\": \"\",\n    \"evidence_kind\": \"EVIDENCE\",\n    \"input_paths\": [\n      \"compatibility/hia-link-disjoint-toolchain-lock.json\",\n      \"compatibility/native-linux-clocksource-cyc2ns-v1-abi.json\",\n      \"compatibility/native-linux-clocksource-cyc2ns-v1-linux-source-lock.json\",\n      \"docs/native-linux-clocksource-cyc2ns-v1.md\",\n      \"src/linux_clocksource_cyc2ns_v1.hepta\",\n      \"src/linux_time64_values_v1.hepta\",\n      \"tests/fixtures/linux_ktime_units_v1/generate_hia_selfhost.py.txt\",\n      \"tests/fixtures/linux_ktime_units_v1/hia_selfhost_signed.py.txt\",\n      \"tests/linux_clocksource_cyc2ns_v1_cases.py\",\n      \"tests/linux_clocksource_cyc2ns_v1_reference.py\",\n      \"tests/linux_clocksource_cyc2ns_v1_text.py\",\n      \"tests/linux_clocksource_delta_v1_text.py\",\n      \"tests/linux_reference/clocksource_cyc2ns_locked/include/linux/clocksource.h\",\n      \"tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_units_locked/include/linux/types.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h\",\n      \"tests/test_linux_clocksource_cyc2ns_v1.py\",\n      \"tools/author_linux_clocksource_cyc2ns_v1.py\"\n    ],\n    \"expected_tests\": 14,\n    \"source_commit\": \"f955b63efb95b891090e258785383ce2fcad6728\"\n  },\n  \"clock_mult_shift\": {\n    \"tests\": [\n      [\n        \"tests/test_author_linux_clock_mult_shift_v1.py\",\n        \"ClockMultShiftAuthorControls\",\n        10\n      ],\n      [\n        \"tests/test_linux_clock_mult_shift_v1.py\",\n        \"ClockMultShiftControls\",\n        14\n      ]\n    ],\n    \"expected_vectors\": 2178,\n    \"text_module\": \"linux_clock_mult_shift_v1_text\",\n    \"evidence_env\": \"HEPTA_CLOCK_MULT_CONTROL_WORK\",\n    \"evidence_kind\": \"mult_shift_globals\",\n    \"input_paths\": [\n      \"compatibility/hia-link-disjoint-toolchain-lock.json\",\n      \"compatibility/native-linux-clock-mult-shift-v1-abi.json\",\n      \"compatibility/native-linux-clock-mult-shift-v1-linux-source-lock.json\",\n      \"compatibility/native-linux-clocksource-cyc2ns-v1-abi.json\",\n      \"docs/native-linux-clock-mult-shift-v1.md\",\n      \"src/linux_clock_mult_shift_v1.hepta\",\n      \"tests/fixtures/linux_clock_mult_shift_v1/linux_ktime_units_v1.hepta.txt\",\n      \"tests/linux_clock_mult_shift_v1_cases.py\",\n      \"tests/linux_clock_mult_shift_v1_reference.py\",\n      \"tests/linux_clock_mult_shift_v1_text.py\",\n      \"tests/linux_reference/clock_mult_shift_locked/arch/x86/include/asm/div64.h\",\n      \"tests/linux_reference/clock_mult_shift_locked/include/asm-generic/div64.h\",\n      \"tests/linux_reference/clock_mult_shift_locked/kernel/time/clocksource.c\",\n      \"tests/linux_reference/clocksource_cyc2ns_locked/include/linux/clocksource.h\",\n      \"tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_units_locked/include/linux/types.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h\",\n      \"tests/test_author_linux_clock_mult_shift_v1.py\",\n      \"tests/test_linux_clock_mult_shift_v1.py\",\n      \"tools/author_linux_clock_mult_shift_v1.py\"\n    ],\n    \"expected_tests\": 24,\n    \"source_commit\": \"af6e10858a9cce163da9afbdfb676c46fcf1adff\"\n  },\n  \"clocksource_limits\": {\n    \"tests\": [\n      [\n        \"tests/test_author_linux_clocksource_limits_v1.py\",\n        \"ClocksourceLimitsAuthorControls\",\n        10\n      ],\n      [\n        \"tests/test_linux_clocksource_limits_v1.py\",\n        \"ClocksourceLimitsControls\",\n        16\n      ]\n    ],\n    \"expected_vectors\": 4910,\n    \"text_module\": \"linux_clocksource_limits_v1_text\",\n    \"evidence_env\": \"HEPTA_CLOCK_LIMITS_CONTROL_WORK\",\n    \"evidence_kind\": \"limits_globals\",\n    \"input_paths\": [\n      \"compatibility/hia-link-disjoint-toolchain-lock.json\",\n      \"compatibility/native-linux-clocksource-limits-v1-abi.json\",\n      \"compatibility/native-linux-clocksource-limits-v1-linux-source-lock.json\",\n      \"docs/native-linux-clocksource-limits-v1-draft.md\",\n      \"docs/native-linux-clocksource-limits-v1-review.md\",\n      \"docs/native-linux-clocksource-limits-v1.md\",\n      \"src/linux_clocksource_limits_v1.hepta\",\n      \"tests/fixtures/linux_clocksource_limits_v1/candidate_author.py.txt\",\n      \"tests/fixtures/linux_clocksource_limits_v1/linux_clock_mult_shift_v1_text.py.txt\",\n      \"tests/fixtures/linux_clocksource_limits_v1/linux_ktime_units_v1.hepta.txt\",\n      \"tests/fixtures/linux_clocksource_limits_v1/literal_goldens.py.txt\",\n      \"tests/linux_clocksource_limits_v1_cases.py\",\n      \"tests/linux_clocksource_limits_v1_reference.py\",\n      \"tests/linux_clocksource_limits_v1_text.py\",\n      \"tests/linux_reference/clocksource_limits_locked/arch/x86/include/asm/div64.h\",\n      \"tests/linux_reference/clocksource_limits_locked/arch/x86/include/uapi/asm/bitsperlong.h\",\n      \"tests/linux_reference/clocksource_limits_locked/include/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/clocksource_limits_locked/include/asm-generic/div64.h\",\n      \"tests/linux_reference/clocksource_limits_locked/include/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/clocksource_limits_locked/include/linux/clocksource.h\",\n      \"tests/linux_reference/clocksource_limits_locked/include/linux/types.h\",\n      \"tests/linux_reference/clocksource_limits_locked/include/uapi/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/clocksource_limits_locked/include/uapi/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/clocksource_limits_locked/include/uapi/linux/types.h\",\n      \"tests/linux_reference/clocksource_limits_locked/kernel/time/clocksource.c\",\n      \"tests/test_author_linux_clocksource_limits_v1.py\",\n      \"tests/test_linux_clocksource_limits_v1.py\",\n      \"tools/author_linux_clocksource_limits_v1.py\"\n    ],\n    \"expected_tests\": 26,\n    \"source_commit\": \"4ef759d77e60c8cca551a38a84182d50e715d5a6\"\n  },\n  \"clockevent_delta2ns\": {\n    \"tests\": [\n      [\n        \"tests/test_linux_clockevent_delta2ns_v1.py\",\n        \"ClockeventDelta2nsControls\",\n        19\n      ]\n    ],\n    \"expected_vectors\": 7278,\n    \"text_module\": \"linux_clockevent_delta2ns_v1_text\",\n    \"evidence_env\": \"\",\n    \"evidence_kind\": \"clockevent_globals\",\n    \"input_paths\": [\n      \"compatibility/hia-link-disjoint-toolchain-lock.json\",\n      \"compatibility/native-linux-clockevent-delta2ns-v1-abi.json\",\n      \"compatibility/native-linux-clockevent-delta2ns-v1-linux-source-lock.json\",\n      \"src/linux_clock_mult_shift_v1.hepta\",\n      \"src/linux_clockevent_delta2ns_v1.hepta\",\n      \"tests/fixtures/linux_clockevent_delta2ns_v1/clock_mult_shift_text.parent.py.txt\",\n      \"tests/fixtures/linux_clockevent_delta2ns_v1/literal_goldens.py.txt\",\n      \"tests/linux_clockevent_delta2ns_v1_cases.py\",\n      \"tests/linux_clockevent_delta2ns_v1_reference.py\",\n      \"tests/linux_clockevent_delta2ns_v1_text.py\",\n      \"tests/linux_reference/clock_mult_shift_locked/arch/x86/include/asm/div64.h\",\n      \"tests/linux_reference/clock_mult_shift_locked/include/asm-generic/div64.h\",\n      \"tests/linux_reference/clockevent_delta2ns_locked/include/linux/clockchips.h\",\n      \"tests/linux_reference/clockevent_delta2ns_locked/kernel/time/clockevents.c\",\n      \"tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_units_locked/include/linux/types.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h\",\n      \"tests/test_linux_clockevent_delta2ns_v1.py\",\n      \"tools/author_linux_clockevent_delta2ns_v1.py\"\n    ],\n    \"expected_tests\": 19,\n    \"source_commit\": \"409d2744f1816f20276b6516d328558ab82154a5\"\n  },\n  \"nsecs_to_jiffies_hz\": {\n    \"tests\": [\n      [\n        \"tests/test_linux_nsecs_to_jiffies_hz_v1.py\",\n        \"NsecsToJiffiesHzControls\",\n        21\n      ]\n    ],\n    \"expected_vectors\": 14828,\n    \"text_module\": \"linux_nsecs_to_jiffies_hz_v1_text\",\n    \"evidence_env\": None,\n    \"evidence_kind\": \"nsecs_jiffies_globals\",\n    \"input_paths\": [\n      \"compatibility/hia-link-disjoint-toolchain-lock.json\",\n      \"compatibility/native-linux-nsecs-to-jiffies-hz-v1-abi.json\",\n      \"compatibility/native-linux-nsecs-to-jiffies-hz-v1-linux-source-lock.json\",\n      \"src/linux_nsecs_to_jiffies_hz_v1.hepta\",\n      \"tests/fixtures/linux_nsecs_to_jiffies_hz_v1/clockevent_text.parent.py.txt\",\n      \"tests/fixtures/linux_nsecs_to_jiffies_hz_v1/linux_clock_mult_shift_v1.hepta.txt\",\n      \"tests/fixtures/linux_nsecs_to_jiffies_hz_v1/literal_goldens.py.txt\",\n      \"tests/linux_nsecs_to_jiffies_hz_v1_cases.py\",\n      \"tests/linux_nsecs_to_jiffies_hz_v1_reference.py\",\n      \"tests/linux_nsecs_to_jiffies_hz_v1_text.py\",\n      \"tests/linux_reference/clock_mult_shift_locked/arch/x86/include/asm/div64.h\",\n      \"tests/linux_reference/clock_mult_shift_locked/include/asm-generic/div64.h\",\n      \"tests/linux_reference/jiffies64_locked/include/linux/jiffies.h\",\n      \"tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_units_locked/include/linux/types.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h\",\n      \"tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h\",\n      \"tests/linux_reference/ktime_units_locked/include/vdso/time64.h\",\n      \"tests/linux_reference/nsecs_jiffies_locked/include/linux/math.h\",\n      \"tests/linux_reference/nsecs_jiffies_locked/include/linux/math64.h\",\n      \"tests/linux_reference/nsecs_jiffies_locked/include/vdso/math64.h\",\n      \"tests/linux_reference/time64_locked/kernel/time/time.c\",\n      \"tests/test_linux_nsecs_to_jiffies_hz_v1.py\",\n      \"tools/author_linux_nsecs_to_jiffies_hz_v1.py\"\n    ],\n    \"expected_tests\": 21,\n    \"source_commit\": \"19b550485241f2966ebacbd75d9573d58379bf5e\"\n  }\n}",
    "count": 1,
    "position": 723
  },
  {
    "label": "sixteen new exact source pins preserving all143 original rows",
    "old": "SOURCE_PIN_TABLE = {\n  \"compatibility/hia-link-disjoint-toolchain-lock.json\": {\n    \"bytes\": 4436,\n    \"mode\": 420,\n    \"sha256\": \"c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04\",\n    \"git_blob\": \"a4b8a2a59ba99c11187cd93c8b0ca402088cd28f\"\n  },\n  \"compatibility/native-linux-jiffies64-v1-abi.json\": {\n    \"bytes\": 8537,\n    \"mode\": 420,\n    \"sha256\": \"9ac3d9eb75358a5a9ef97c400f912e1d57f0953d23a1ee7611fdb927f08efe0c\",\n    \"git_blob\": \"e74305e0da57fde8f6985e6f80996251d2d85c68\"\n  },\n  \"compatibility/native-linux-ktime-order-v1-abi.json\": {\n    \"bytes\": 5078,\n    \"mode\": 420,\n    \"sha256\": \"3be4b1315f3acdcd9bb9d19f2fff206c11e576c1dc1d7ce5cce03dc9d36186e8\",\n    \"git_blob\": \"327b01bd195d4e446e854519caeed5394ee3a0f4\"\n  },\n  \"compatibility/native-linux-ktime-order-v1-linux-source-lock.json\": {\n    \"bytes\": 4592,\n    \"mode\": 420,\n    \"sha256\": \"8c1bf201044020303973b890cff38c7f49ffc225c4152da9a6c9a4ee0f8ef1d1\",\n    \"git_blob\": \"d458c19067be5885d77e7ead58beae2fdc7f4793\"\n  },\n  \"docs/native-linux-ktime-order-v1.md\": {\n    \"bytes\": 7119,\n    \"mode\": 420,\n    \"sha256\": \"0e2c861b8007c0a7d942eb07166673cfa72c974ee256716809fb4d56d573c536\",\n    \"git_blob\": \"dc5923f9112cf11d1db98c829ea50e52bca86bb2\"\n  },\n  \"src/linux_ktime_order_v1.hepta\": {\n    \"bytes\": 1589,\n    \"mode\": 420,\n    \"sha256\": \"dd79981d3932688d9b459a699bbdd5470b4e36e4c980f0a947d972c5a113e5ce\",\n    \"git_blob\": \"75c9d406932ce08f9b860eca087eb98d181d1707\"\n  },\n  \"src/linux_time64_values_v1.hepta\": {\n    \"bytes\": 19589,\n    \"mode\": 420,\n    \"sha256\": \"5c774fd235bb253655835e7237235f3e8dc3f885b59708d52edfcb4fd84982f1\",\n    \"git_blob\": \"e47232fcc904c97aa5c8feffaf68f7e855a2cfc0\"\n  },\n  \"tests/linux_ktime_order_v1_cases.py\": {\n    \"bytes\": 3254,\n    \"mode\": 420,\n    \"sha256\": \"3f22a68985981a8606910db617af8e4bd2156f62cd72d5315ea51f1a0dc8425c\",\n    \"git_blob\": \"0e111c071d65ee6df8a0d1e4b19fc0ea2ba42374\"\n  },\n  \"tests/linux_ktime_order_v1_reference.py\": {\n    \"bytes\": 1701,\n    \"mode\": 420,\n    \"sha256\": \"89a0cfbb296b85d14cd462cd147e55fbc3a2729e2081aaa1f64d95101edebf95\",\n    \"git_blob\": \"cca16992976d79fc277cb335b28f927390863e7b\"\n  },\n  \"tests/linux_ktime_order_v1_text.py\": {\n    \"bytes\": 10415,\n    \"mode\": 420,\n    \"sha256\": \"7a2493c084239f2efbee2ddce5a204fa4008d2bed76b7e30310a1ea0591f8403\",\n    \"git_blob\": \"b3a2966ff488aa31e6b71286f534ff658a8d62ee\"\n  },\n  \"tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h\": {\n    \"bytes\": 863,\n    \"mode\": 420,\n    \"sha256\": \"6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a\",\n    \"git_blob\": \"a248545f1e18ca3919a3971fa2df23ec09194807\"\n  },\n  \"tests/linux_reference/ktime_units_locked/include/linux/ktime.h\": {\n    \"bytes\": 5542,\n    \"mode\": 420,\n    \"sha256\": \"760577ab19ee8552aeb822ae1a1114b0caa3b5e6e821063eb52b1fc4f2d6816a\",\n    \"git_blob\": \"f247e564602fcc0614d8f1cf08e340dfa280c381\"\n  },\n  \"tests/linux_reference/ktime_units_locked/include/linux/types.h\": {\n    \"bytes\": 7039,\n    \"mode\": 420,\n    \"sha256\": \"d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6\",\n    \"git_blob\": \"53e0adca4b9fb516e5b7bbcaadeced855fa567b2\"\n  },\n  \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h\": {\n    \"bytes\": 879,\n    \"mode\": 420,\n    \"sha256\": \"faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc\",\n    \"git_blob\": \"1ed06964257c384b9a8cb0df90a650d043f8f232\"\n  },\n  \"tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h\": {\n    \"bytes\": 2035,\n    \"mode\": 420,\n    \"sha256\": \"f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd\",\n    \"git_blob\": \"48b933938877d95d6c2a412ed2d7b2e62ace2797\"\n  },\n  \"tests/test_linux_ktime_order_v1_models.py\": {\n    \"bytes\": 16800,\n    \"mode\": 420,\n    \"sha256\": \"4a871fe6ba01fbe26a8bd06b45a749cd90884c369f3d3fd1e192cfafa54b8828\",\n    \"git_blob\": \"3a67c6fb2875b6b08a6dd8ef9ebbec339f519068\"\n  },\n  \"tools/author_linux_ktime_order_v1.py\": {\n    \"bytes\": 16489,\n    \"mode\": 420,\n    \"sha256\": \"89fa315d31c89f45d4fc424558464c38c292423afc943cc5c6c35b4ca6b3c7a4\",\n    \"git_blob\": \"fb1bd8dc157ab1cdc1145e2fa9775ed735787060\"\n  },\n  \"compatibility/native-linux-ktime-set-v1-abi.json\": {\n    \"bytes\": 1981,\n    \"mode\": 420,\n    \"sha256\": \"30c4f7be43bd93604a59b25cb3bde00af7680b60d40f56a7e75e465bdf44ec96\",\n    \"git_blob\": \"e8d424ab770064e6b2fc53418294469375e52a68\"\n  },\n  \"compatibility/native-linux-ktime-set-v1-linux-source-lock.json\": {\n    \"bytes\": 8685,\n    \"mode\": 420,\n    \"sha256\": \"f136a71f9b7150170832ac7f6d318cb6a343b031d6c4b4953f4e04a4d6073b2c\",\n    \"git_blob\": \"1fcea1a714d3d8570c1072dd96b2dc4f5d9263c1\"\n  },\n  \"docs/native-linux-ktime-set-v1.md\": {\n    \"bytes\": 2849,\n    \"mode\": 420,\n    \"sha256\": \"daccfe54f68e861fab294a7e21d8f08cd5cb374dd2c4cfaa6715038c63d669d8\",\n    \"git_blob\": \"d79527697f3b5fed085db890309e7ab4bca096d8\"\n  },\n  \"src/linux_ktime_set_v1.hepta\": {\n    \"bytes\": 783,\n    \"mode\": 420,\n    \"sha256\": \"a92c713d265e1d10cfbbf9a3f99e00b7bbbf2eb1aeb21984836c44acfd825d2e\",\n    \"git_blob\": \"7a8d29052afeaf15b689fadb4c88492e9b14e909\"\n  },\n  \"tests/fixtures/linux_ktime_units_v1/generate_hia_selfhost.py.txt\": {\n    \"bytes\": 86483,\n    \"mode\": 420,\n    \"sha256\": \"3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0\",\n    \"git_blob\": \"5a509c2592420c6fcb869be2dc41da2e1630a419\"\n  },\n  \"tests/fixtures/linux_ktime_units_v1/hia_selfhost_signed.py.txt\": {\n    \"bytes\": 3642,\n    \"mode\": 420,\n    \"sha256\": \"eb3140aed200e975f613b68b9e4d386dd3a8343596439dfa747646e93c40b555\",\n    \"git_blob\": \"d831a704c6e21eb9d2bcf145d18a229c53916b5d\"\n  },\n  \"tests/linux_ktime_set_v1_cases.py\": {\n    \"bytes\": 1888,\n    \"mode\": 420,\n    \"sha256\": \"b3d27e169eba64f328a7317614bd8a65ca5e1639d154dda2eac54dfc02ede39d\",\n    \"git_blob\": \"18ecc46f1d93d895ba77cd945788a4ecfbabb136\"\n  },\n  \"tests/linux_ktime_set_v1_reference.py\": {\n    \"bytes\": 958,\n    \"mode\": 420,\n    \"sha256\": \"7ce0a5bc12e841a68cb168744ef74a6059175f70b9e9908f393ee38402bb654c\",\n    \"git_blob\": \"e4f0e46cf1c2e41f0fa3373c2307d1f578e851a3\"\n  },\n  \"tests/linux_ktime_set_v1_text.py\": {\n    \"bytes\": 10458,\n    \"mode\": 420,\n    \"sha256\": \"90ade3e48d5f3775c3b70b398daf9fad7fa62d6c93f88ac5fbf1c716bd0ddc95\",\n    \"git_blob\": \"2a907e45adbe54dc8f18d6edd48cb3c3694c739c\"\n  },\n  \"tests/linux_reference/ktime_delta_locked/Documentation/atomic_t.txt\": {\n    \"bytes\": 10220,\n    \"mode\": 420,\n    \"sha256\": \"717673f723f57ea07ca03d919e2a21e8fc2ce8c8808d3a1c6a9c36ae79885fe0\",\n    \"git_blob\": \"bee3b1bca9a7b46bcf9911f036c3280e77b4405a\"\n  },\n  \"tests/linux_reference/ktime_delta_locked/Makefile\": {\n    \"bytes\": 81061,\n    \"mode\": 420,\n    \"sha256\": \"a22fc6cb004a4379d2675514a9b90d3a13798d1d9284690ca80253b54c4a8d77\",\n    \"git_blob\": \"05c5b682ad50889915dcd3dd242e9eb00ae5d4a8\"\n  },\n  \"tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h\": {\n    \"bytes\": 321,\n    \"mode\": 420,\n    \"sha256\": \"8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43\",\n    \"git_blob\": \"5d72c84588388793d0d54a21b8252c48af3347d6\"\n  },\n  \"tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h\": {\n    \"bytes\": 1466,\n    \"mode\": 420,\n    \"sha256\": \"58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b\",\n    \"git_blob\": \"90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0\"\n  },\n  \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h\": {\n    \"bytes\": 1107,\n    \"mode\": 420,\n    \"sha256\": \"fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6\",\n    \"git_blob\": \"fadb3f857f2855db40dca88333d977e6a51b4c11\"\n  },\n  \"tests/linux_reference/ktime_units_locked/include/vdso/time64.h\": {\n    \"bytes\": 426,\n    \"mode\": 420,\n    \"sha256\": \"7bea2fb74771207f25d0d7659867388c65b74479e0aa7903c4ad0c7e8fac5834\",\n    \"git_blob\": \"b40cfa2aa33c8dea1aa431cdf7af97ab45b7f9fb\"\n  },\n  \"tests/linux_reference/time64_locked/include/linux/time64.h\": {\n    \"bytes\": 4793,\n    \"mode\": 420,\n    \"sha256\": \"4cc08243de589f85df68411aa998af561e77fb7c3ed024dfc2ed7738606ce1b1\",\n    \"git_blob\": \"9934331c7b86b7fb981c7aec0494ac2f5e72977e\"\n  },\n  \"tests/test_linux_ktime_set_v1.py\": {\n    \"bytes\": 15711,\n    \"mode\": 420,\n    \"sha256\": \"418b0aea1cce30ea2ef613da7ef487c2fc0aaf4787fede804b17612c2f143fc7\",\n    \"git_blob\": \"2bee0808394e004c25486ea62ac59f9a2cf6a162\"\n  },\n  \"tools/author_linux_ktime_set_v1.py\": {\n    \"bytes\": 17333,\n    \"mode\": 420,\n    \"sha256\": \"1129dc062be42f3db083ddd5c8d9fd437a3a5d765e663e3c3bf939f9b6dcd03f\",\n    \"git_blob\": \"a85546e2cf12bb09ae96f5358ccdece414d94fb8\"\n  },\n  \"compatibility/native-linux-ktime-add-safe-v1-abi.json\": {\n    \"bytes\": 1823,\n    \"mode\": 420,\n    \"sha256\": \"dd42312729fb78557c8a03dc646c9039bf31c04c1c2d902770e3021701342110\",\n    \"git_blob\": \"fd382934400a01c92e82bd1309508b84a5634396\"\n  },\n  \"compatibility/native-linux-ktime-add-safe-v1-linux-source-lock.json\": {\n    \"bytes\": 8256,\n    \"mode\": 420,\n    \"sha256\": \"4ef6fe7ba245cd8ab38f1f6eae49462c89478005ca697e0181f518f0dbe10097\",\n    \"git_blob\": \"df82d3a449b766c06291ef2b9ec5e224c851d4ec\"\n  },\n  \"docs/native-linux-ktime-add-safe-v1.md\": {\n    \"bytes\": 6259,\n    \"mode\": 420,\n    \"sha256\": \"c8314cc64125ede64a8f8051c28382460c5cbe4ef6f2d71bff08d1483574df02\",\n    \"git_blob\": \"7fc095084ae6fba563aac9f1a663545a5151356b\"\n  },\n  \"src/linux_ktime_add_safe_v1.hepta\": {\n    \"bytes\": 1188,\n    \"mode\": 420,\n    \"sha256\": \"e00c810fb366814c6f401cfbaece8d8b17390704a6defe66f98b6244e27650d0\",\n    \"git_blob\": \"4e53a2202828dd3503eb8a18dbed42c368c47b97\"\n  },\n  \"tests/linux_ktime_add_safe_v1_cases.py\": {\n    \"bytes\": 1776,\n    \"mode\": 420,\n    \"sha256\": \"f8fa680b81783265c6c3b62b84f84949c73734d0b916d798fca6c727304ddbfe\",\n    \"git_blob\": \"4dfc94c5747061dc3f2d9005372f56a77128d77d\"\n  },\n  \"tests/linux_ktime_add_safe_v1_reference.py\": {\n    \"bytes\": 899,\n    \"mode\": 420,\n    \"sha256\": \"a169726d4f9b5193bab5d968fb0cf05a9cc56f488128007e9755b0e13d8d6494\",\n    \"git_blob\": \"2fb4906dff979ba8cebe16ced915663837af124b\"\n  },\n  \"tests/linux_ktime_add_safe_v1_text.py\": {\n    \"bytes\": 10319,\n    \"mode\": 420,\n    \"sha256\": \"696abcbfc48dff698244c8d74a119d442d057020473326d019149cbbe81f9c0d\",\n    \"git_blob\": \"946c2b7b371eeb6470b4ac9e96a7c67602f87718\"\n  },\n  \"tests/linux_reference/ktime_add_safe_locked/kernel/time/hrtimer.c\": {\n    \"bytes\": 79019,\n    \"mode\": 420,\n    \"sha256\": \"c0d90e9ca887aade1f4173b8a1ba0f24464bcc458cc18472bd6652bd60c93991\",\n    \"git_blob\": \"cbf1693c86b3873f6ac5ed04bae7edccee485f88\"\n  },\n  \"tests/test_linux_ktime_add_safe_v1.py\": {\n    \"bytes\": 16283,\n    \"mode\": 420,\n    \"sha256\": \"3293db2044729044df17309296d6e312e7ca35c1d31ce70cd4a2beab703d0709\",\n    \"git_blob\": \"a100cbaa630b8983688491def3785d2188cb734f\"\n  },\n  \"tools/author_linux_ktime_add_safe_v1.py\": {\n    \"bytes\": 17133,\n    \"mode\": 420,\n    \"sha256\": \"ce3c8fb2010e54c6d79f45c109e1c0ae6ed04b9a4fd5d9691f03d7251e1d90b2\",\n    \"git_blob\": \"b357d7a79a4e66dff6cf2718a0490c4df2909e8d\"\n  },\n  \"compatibility/native-linux-ktime-delta-v1-abi.json\": {\n    \"bytes\": 7113,\n    \"mode\": 420,\n    \"sha256\": \"1fe140a81a2c792ef9b89daf91f0fb73bbfa3dd7966c5524817356c99667b6eb\",\n    \"git_blob\": \"b39dca8faf6a7acbc44ae188673929118eaf7a05\"\n  },\n  \"compatibility/native-linux-ktime-delta-v1-linux-source-lock.json\": {\n    \"bytes\": 6780,\n    \"mode\": 420,\n    \"sha256\": \"0f8391ab88c0e3d9c388f5784ad4835af556634b1946c684bc95b67df7068ad3\",\n    \"git_blob\": \"1ba54abcc85a8e65393874f027d2ff1754bfb0b1\"\n  },\n  \"compatibility/native-linux-ktime-units-v1-abi.json\": {\n    \"bytes\": 5845,\n    \"mode\": 420,\n    \"sha256\": \"98865ba52eb5dabfde8b2ec0251a0907b95cab3760ffffec03caeb8262e3c312\",\n    \"git_blob\": \"cb580b9b44493a3af2bf58a7c5441c7169070ab3\"\n  },\n  \"docs/native-linux-ktime-delta-v1.md\": {\n    \"bytes\": 7844,\n    \"mode\": 420,\n    \"sha256\": \"870a42c210c76f267ecc9e97170b651ac9481349eed893ca5b44bc6622e84421\",\n    \"git_blob\": \"a4a91aa5a8ff02ca1bb756c5a72a84c334c3fe24\"\n  },\n  \"src/linux_ktime_delta_v1.hepta\": {\n    \"bytes\": 5776,\n    \"mode\": 420,\n    \"sha256\": \"0d1cb950649d913f66f0aecfdb9a20c143842ea7ae7010e42ab4f8c25fc8ce2e\",\n    \"git_blob\": \"768d887f966b3dae1214a7a60f8858dee6251fa5\"\n  },\n  \"src/linux_ktime_units_v1.hepta\": {\n    \"bytes\": 5278,\n    \"mode\": 420,\n    \"sha256\": \"79a65870741481189201a10d1cf5eac1d43d267ff88f1868353e16831648f36d\",\n    \"git_blob\": \"6596b3f8b21e83a563569c7aa0aee4a995cccbdd\"\n  },\n  \"tests/fixtures/linux_ktime_delta_v1/generate_hia_selfhost.py.txt\": {\n    \"bytes\": 86483,\n    \"mode\": 420,\n    \"sha256\": \"3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0\",\n    \"git_blob\": \"5a509c2592420c6fcb869be2dc41da2e1630a419\"\n  },\n  \"tests/fixtures/linux_ktime_delta_v1/hia_selfhost_signed.py.txt\": {\n    \"bytes\": 3642,\n    \"mode\": 420,\n    \"sha256\": \"eb3140aed200e975f613b68b9e4d386dd3a8343596439dfa747646e93c40b555\",\n    \"git_blob\": \"d831a704c6e21eb9d2bcf145d18a229c53916b5d\"\n  },\n  \"tests/fixtures/linux_ktime_delta_v1/units_interpreter.py.txt\": {\n    \"bytes\": 12525,\n    \"mode\": 420,\n    \"sha256\": \"ebeb0a0ce499d858d5c704e6bd4bd98a19ecb8d39e8d852a02ff292284a6b1e8\",\n    \"git_blob\": \"2ad646632fb785ad0b105103596a2380d41f731d\"\n  },\n  \"tests/linux_ktime_delta_v1_cases.py\": {\n    \"bytes\": 4413,\n    \"mode\": 420,\n    \"sha256\": \"4393f3a311ad8636ec5ac26721eae6d424a59f20cad3569182d942c795387e68\",\n    \"git_blob\": \"4c7289de026ebef8925742426fb70cf6985dae50\"\n  },\n  \"tests/linux_ktime_delta_v1_interpreter.py\": {\n    \"bytes\": 12586,\n    \"mode\": 420,\n    \"sha256\": \"f4054514b03f75e3c4f22bf7fe4af408c497e71b3ab7456c469520efa9a46b70\",\n    \"git_blob\": \"188b17d901bb1f500d3da285d8ce9e8b28b9d9c4\"\n  },\n  \"tests/linux_ktime_delta_v1_reference.py\": {\n    \"bytes\": 2471,\n    \"mode\": 420,\n    \"sha256\": \"625bf0567ac65fc93a25070fda19bc772a9693e519561c185ce547381d399327\",\n    \"git_blob\": \"4f64f17e8735e67b4b186a68d943412add5742f7\"\n  },\n  \"tests/linux_reference/ktime_delta_locked/Documentation/core-api/wrappers/atomic_t.rst\": {\n    \"bytes\": 321,\n    \"mode\": 420,\n    \"sha256\": \"80a32b6b052d30b3ae87b500275e2f5b8b3243ee5e91cea9ad5909b21bdd7b10\",\n    \"git_blob\": \"ed109a964c778914d0b1641d201f65cb6e94ea8c\"\n  },\n  \"tests/linux_reference/ktime_delta_locked/arch/x86/include/uapi/asm/bitsperlong.h\": {\n    \"bytes\": 321,\n    \"mode\": 420,\n    \"sha256\": \"8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43\",\n    \"git_blob\": \"5d72c84588388793d0d54a21b8252c48af3347d6\"\n  },\n  \"tests/linux_reference/ktime_delta_locked/include/asm-generic/bitsperlong.h\": {\n    \"bytes\": 1466,\n    \"mode\": 420,\n    \"sha256\": \"58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b\",\n    \"git_blob\": \"90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0\"\n  },\n  \"tests/linux_reference/ktime_delta_locked/include/asm-generic/int-ll64.h\": {\n    \"bytes\": 863,\n    \"mode\": 420,\n    \"sha256\": \"6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a\",\n    \"git_blob\": \"a248545f1e18ca3919a3971fa2df23ec09194807\"\n  },\n  \"tests/linux_reference/ktime_delta_locked/include/linux/ktime.h\": {\n    \"bytes\": 5542,\n    \"mode\": 420,\n    \"sha256\": \"760577ab19ee8552aeb822ae1a1114b0caa3b5e6e821063eb52b1fc4f2d6816a\",\n    \"git_blob\": \"f247e564602fcc0614d8f1cf08e340dfa280c381\"\n  },\n  \"tests/linux_reference/ktime_delta_locked/include/linux/types.h\": {\n    \"bytes\": 7039,\n    \"mode\": 420,\n    \"sha256\": \"d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6\",\n    \"git_blob\": \"53e0adca4b9fb516e5b7bbcaadeced855fa567b2\"\n  },\n  \"tests/linux_reference/ktime_delta_locked/include/uapi/asm-generic/bitsperlong.h\": {\n    \"bytes\": 1107,\n    \"mode\": 420,\n    \"sha256\": \"fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6\",\n    \"git_blob\": \"fadb3f857f2855db40dca88333d977e6a51b4c11\"\n  },\n  \"tests/linux_reference/ktime_delta_locked/include/uapi/asm-generic/int-ll64.h\": {\n    \"bytes\": 879,\n    \"mode\": 420,\n    \"sha256\": \"faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc\",\n    \"git_blob\": \"1ed06964257c384b9a8cb0df90a650d043f8f232\"\n  },\n  \"tests/linux_reference/ktime_delta_locked/include/uapi/linux/types.h\": {\n    \"bytes\": 2035,\n    \"mode\": 420,\n    \"sha256\": \"f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd\",\n    \"git_blob\": \"48b933938877d95d6c2a412ed2d7b2e62ace2797\"\n  },\n  \"tests/linux_reference/ktime_delta_locked/include/vdso/time64.h\": {\n    \"bytes\": 426,\n    \"mode\": 420,\n    \"sha256\": \"7bea2fb74771207f25d0d7659867388c65b74479e0aa7903c4ad0c7e8fac5834\",\n    \"git_blob\": \"b40cfa2aa33c8dea1aa431cdf7af97ab45b7f9fb\"\n  },\n  \"tests/test_author_linux_ktime_delta_v1.py\": {\n    \"bytes\": 11257,\n    \"mode\": 420,\n    \"sha256\": \"946cf67e9e75be732dd5445007dc66a74569f58e64d28ac591252f820514dea7\",\n    \"git_blob\": \"83e5ce5724208c5133cf64613c26c3668d8ec421\"\n  },\n  \"tests/test_linux_ktime_delta_v1_models.py\": {\n    \"bytes\": 13936,\n    \"mode\": 420,\n    \"sha256\": \"79bd23bef1f07b5435524c4ffb76a802ee4019de70f3225fc70b08b36a37f1ae\",\n    \"git_blob\": \"81bc3b183beb4f9415204b99de3c12d4aabde9a6\"\n  },\n  \"tools/author_linux_ktime_delta_v1.py\": {\n    \"bytes\": 21993,\n    \"mode\": 420,\n    \"sha256\": \"bf6fe9c7bf76ad218166429bbb2e3915eea8c4640c644b4d1e3bfc743ac8fd61\",\n    \"git_blob\": \"bb1bdf010bfb6262e264d1151ebc51114c3262a7\"\n  },\n  \"compatibility/native-linux-clocksource-delta-v1-abi.json\": {\n    \"bytes\": 1958,\n    \"mode\": 420,\n    \"sha256\": \"84573af68ef30e0cec5a2a32e6cdbe562c8560554c152f68ebcb00a877922ac1\",\n    \"git_blob\": \"b5236dfdd598d39976c6779da83df2c9500edcc8\"\n  },\n  \"compatibility/native-linux-clocksource-delta-v1-linux-source-lock.json\": {\n    \"bytes\": 5296,\n    \"mode\": 420,\n    \"sha256\": \"9b750b830970bef7435ca2bbbf8b08d0bf157339e5fec87031f22692622fde33\",\n    \"git_blob\": \"c9601754106462255eb62f87aa3526e45b4e1ca5\"\n  },\n  \"docs/native-linux-clocksource-delta-v1.md\": {\n    \"bytes\": 2644,\n    \"mode\": 420,\n    \"sha256\": \"9b08bfa83aa6d833e689dfdd78541902d5d76051cbfdfbf09018e4b21bda1fdf\",\n    \"git_blob\": \"e7299be4a364b72cb98db32b6665d7a237ee6732\"\n  },\n  \"src/linux_clocksource_delta_v1.hepta\": {\n    \"bytes\": 546,\n    \"mode\": 420,\n    \"sha256\": \"7ecf689a3ca07103c61ffcf28ec084d24f23cf8e78c908f5a279c04f64c2b83f\",\n    \"git_blob\": \"8d8d4ee7d3db4efe763b5f53ae9567dbccfdb3e7\"\n  },\n  \"tests/linux_clocksource_delta_v1_cases.py\": {\n    \"bytes\": 1864,\n    \"mode\": 420,\n    \"sha256\": \"32ce5a75e11dd10e60faaf203bcb97f9c263ecf9b9c22c11eccc80426f811f74\",\n    \"git_blob\": \"2cbe7b5c86b66044911662cb73d16446f5126470\"\n  },\n  \"tests/linux_clocksource_delta_v1_reference.py\": {\n    \"bytes\": 1122,\n    \"mode\": 420,\n    \"sha256\": \"eab108bd4b6373f16a4d92ddadf8a500faeacd3162cffd252bab83b55e73a07b\",\n    \"git_blob\": \"d20a66b077da20b0ca88f1848b89494cf1679cb1\"\n  },\n  \"tests/linux_clocksource_delta_v1_text.py\": {\n    \"bytes\": 10576,\n    \"mode\": 420,\n    \"sha256\": \"f220c5fa5038b0608c516ea14549bebf284ffcc69775be6c7fdcb13835a8266e\",\n    \"git_blob\": \"898281b8e0fa1b658c305a270a4d57895ebd4b12\"\n  },\n  \"tests/linux_reference/clocksource_delta_locked/kernel/time/timekeeping_internal.h\": {\n    \"bytes\": 1579,\n    \"mode\": 420,\n    \"sha256\": \"191768f481fb5bbf1ca6e146332e8fdd80df3a0fa0d7185b8f370d4b23b50b83\",\n    \"git_blob\": \"6d719b8e5ea2d5516948ddb1ac3bba291b50b8ba\"\n  },\n  \"tests/test_linux_clocksource_delta_v1.py\": {\n    \"bytes\": 14819,\n    \"mode\": 420,\n    \"sha256\": \"da53dc5f953b7675456ceed495362dd7184ee49007aff0b98b1e10152ebcbbe8\",\n    \"git_blob\": \"6366bc3b5b280bf5e2ceecf72bb97b033250a7ca\"\n  },\n  \"tools/author_linux_clocksource_delta_v1.py\": {\n    \"bytes\": 14136,\n    \"mode\": 420,\n    \"sha256\": \"570ac1de2b491bd34b5c244a935237ad1eb1a095f2b0dbf889e7d2e823cb478e\",\n    \"git_blob\": \"17eb8b57517789bab0993a4ead7550fa499fde48\"\n  },\n  \"compatibility/native-linux-clocksource-cyc2ns-v1-abi.json\": {\n    \"bytes\": 2973,\n    \"mode\": 420,\n    \"sha256\": \"bed9b165a1c7ca5e3105d56f7239d6a3ddb829426d9e7e2d09b589cdce4a4150\",\n    \"git_blob\": \"bb6b38d8b9ecb3ebb8f195247ce8ba5a63d53500\"\n  },\n  \"compatibility/native-linux-clocksource-cyc2ns-v1-linux-source-lock.json\": {\n    \"bytes\": 5298,\n    \"mode\": 420,\n    \"sha256\": \"343a88812d559157e098a84ea0af85ebce3179e8f7f2ab6db3786bdce74cb14c\",\n    \"git_blob\": \"9de6dd9520106f10184076fedc438be8d8f197f5\"\n  },\n  \"docs/native-linux-clocksource-cyc2ns-v1.md\": {\n    \"bytes\": 7006,\n    \"mode\": 420,\n    \"sha256\": \"2c706f54639f1af80ccc184c8e31cf58e9e621b1b1cd6f1fe68873a164796bd7\",\n    \"git_blob\": \"553bdbd844eff25d49d9981e1c745eb745a3ea1e\"\n  },\n  \"src/linux_clocksource_cyc2ns_v1.hepta\": {\n    \"bytes\": 3211,\n    \"mode\": 420,\n    \"sha256\": \"9bf22d6e01e0fc6b70f6c8f1b9ef84989212a9b5bf7f1dcdcce7cd652bfdaec6\",\n    \"git_blob\": \"e750186f18bfbd4c9b5db7e8a6991291c17f4e3e\"\n  },\n  \"tests/linux_clocksource_cyc2ns_v1_cases.py\": {\n    \"bytes\": 2777,\n    \"mode\": 420,\n    \"sha256\": \"91b257542cd6a6571185f8399fb39f9c871837acee6b4a70146d98c7b5bad6b9\",\n    \"git_blob\": \"ac782f53bba52ea87aa9e17e00136189eead2cd7\"\n  },\n  \"tests/linux_clocksource_cyc2ns_v1_reference.py\": {\n    \"bytes\": 1494,\n    \"mode\": 420,\n    \"sha256\": \"c44ada1071d18ce5e3ef03c1dd4abb05eced3a742fda0ab2cbf3f432cd8aa531\",\n    \"git_blob\": \"2b2b75b8ad445206f80c24199ac2b85fd0a4c5c3\"\n  },\n  \"tests/linux_clocksource_cyc2ns_v1_text.py\": {\n    \"bytes\": 13476,\n    \"mode\": 420,\n    \"sha256\": \"11197b8afd8f6808f70814048968fc4f294ba4065e7e9ae6c8af6434395cc5c3\",\n    \"git_blob\": \"eb5c47d4fda3972517bf62c676fcf30f2bc0f705\"\n  },\n  \"tests/linux_reference/clocksource_cyc2ns_locked/include/linux/clocksource.h\": {\n    \"bytes\": 11900,\n    \"mode\": 420,\n    \"sha256\": \"1ee6bfd650f9a7daa0fd566336860a525338046eb9ffa46ebc5762dbf8ce4d97\",\n    \"git_blob\": \"283d7297aa79bf48aafa4c21b3b178f491963c56\"\n  },\n  \"tests/test_linux_clocksource_cyc2ns_v1.py\": {\n    \"bytes\": 27543,\n    \"mode\": 420,\n    \"sha256\": \"5903ad759cebc5779eee29d791b295cec3b366c4c2b49075933693b18583b021\",\n    \"git_blob\": \"1a2b99a94760fa942e415792258f988a723835a7\"\n  },\n  \"tools/author_linux_clocksource_cyc2ns_v1.py\": {\n    \"bytes\": 19766,\n    \"mode\": 420,\n    \"sha256\": \"d7533a149f8b116c2a5ad5242c13557c2c4fedcc52c8a64e99e5f4c382f647c4\",\n    \"git_blob\": \"b97fa4f9c8b64f8576873ed9db19149e17f481ba\"\n  },\n  \"compatibility/native-linux-clock-mult-shift-v1-abi.json\": {\n    \"bytes\": 3735,\n    \"git_blob\": \"d3f13e96524fe2085a94da579207de3e276de3c8\",\n    \"mode\": 420,\n    \"sha256\": \"6d9e86d5796ae04de47c6066a452d861921fe0c6a375cefbdc4e006fccf3375f\"\n  },\n  \"compatibility/native-linux-clock-mult-shift-v1-linux-source-lock.json\": {\n    \"bytes\": 7240,\n    \"git_blob\": \"8611377037a057108caf29df0a557b143463c379\",\n    \"mode\": 420,\n    \"sha256\": \"6440e87bd41007ebe63a8ff5ca97aa5af724d7899a36fb4931932be3ef25006e\"\n  },\n  \"docs/native-linux-clock-mult-shift-v1.md\": {\n    \"bytes\": 6741,\n    \"git_blob\": \"ebc3abdf5e9d68554b1bd1a3b788cabf9b7dd148\",\n    \"mode\": 420,\n    \"sha256\": \"ff52d0ee8c5a67f4459de0793fc000bb12a25b2f542a44122919cb56fa56fcb6\"\n  },\n  \"src/linux_clock_mult_shift_v1.hepta\": {\n    \"bytes\": 7477,\n    \"git_blob\": \"7e7b7566ef3f00537c5babc121589009bb2ca459\",\n    \"mode\": 420,\n    \"sha256\": \"89c205de952eff96722cbe0d596080c013a66def2e87b147e42d673a3eb690b8\"\n  },\n  \"tests/fixtures/linux_clock_mult_shift_v1/linux_ktime_units_v1.hepta.txt\": {\n    \"bytes\": 5278,\n    \"git_blob\": \"6596b3f8b21e83a563569c7aa0aee4a995cccbdd\",\n    \"mode\": 420,\n    \"sha256\": \"79a65870741481189201a10d1cf5eac1d43d267ff88f1868353e16831648f36d\"\n  },\n  \"tests/linux_clock_mult_shift_v1_cases.py\": {\n    \"bytes\": 1878,\n    \"git_blob\": \"f07e587a52ca8e573c9b0bb79b4b18833ef5aee2\",\n    \"mode\": 420,\n    \"sha256\": \"7ce0b434f180da6f319f88517af09f472d1873e4609d9706a1a6bf36b0f68d24\"\n  },\n  \"tests/linux_clock_mult_shift_v1_reference.py\": {\n    \"bytes\": 1554,\n    \"git_blob\": \"8a07c814c2b8bc602c8b06dece66e48fa24ee806\",\n    \"mode\": 420,\n    \"sha256\": \"f5e2388c0ae41db17e69033e6fd705c6f490f634b34cf43fa0d537a03a18329a\"\n  },\n  \"tests/linux_clock_mult_shift_v1_text.py\": {\n    \"bytes\": 17917,\n    \"git_blob\": \"0c05b820fd9f5b4a9aed8d81be569991b8fc2c77\",\n    \"mode\": 420,\n    \"sha256\": \"f6e079e3c41110d25709fd6d1d42535827789bae8ff12d62aa7d8a258fec507b\"\n  },\n  \"tests/linux_reference/clock_mult_shift_locked/arch/x86/include/asm/div64.h\": {\n    \"bytes\": 3113,\n    \"git_blob\": \"8a2d343f977ec788f29104b1fa76c7f3b7576e47\",\n    \"mode\": 420,\n    \"sha256\": \"db53b75a92cb42107f5e7e98fabd6bff05a04720ad110755facaad5eac34a7fb\"\n  },\n  \"tests/linux_reference/clock_mult_shift_locked/include/asm-generic/div64.h\": {\n    \"bytes\": 6173,\n    \"git_blob\": \"25e7b4b58dcf55a395b9db72e01f2cd220da58a0\",\n    \"mode\": 420,\n    \"sha256\": \"288acb881f07893b78dde25bd9df2185db53442a38dc42de4ece20e34a7ccdb9\"\n  },\n  \"tests/linux_reference/clock_mult_shift_locked/kernel/time/clocksource.c\": {\n    \"bytes\": 44001,\n    \"git_blob\": \"58c0ca11cdc5a5923632c9ef10e0a9f7cf798fb5\",\n    \"mode\": 420,\n    \"sha256\": \"b5000d02b088d5e6c72a2059d81499daeed0bb488e26e4cbbd7f8364ed89a217\"\n  },\n  \"tests/test_author_linux_clock_mult_shift_v1.py\": {\n    \"bytes\": 9858,\n    \"git_blob\": \"4e8b15359ccbb4643f4d8f7e6c069ad8b1765841\",\n    \"mode\": 420,\n    \"sha256\": \"6e322e371fabf3d1b185b01ce050be042e65f413459854cd5b6c34cf0729acbf\"\n  },\n  \"tests/test_linux_clock_mult_shift_v1.py\": {\n    \"bytes\": 21380,\n    \"git_blob\": \"41e54537abf33462ce8ab936066d679c7df16274\",\n    \"mode\": 420,\n    \"sha256\": \"743be169f56b102a966e1af88c5b2729b0d8db406342c597727c3a532128b2df\"\n  },\n  \"tools/author_linux_clock_mult_shift_v1.py\": {\n    \"bytes\": 30736,\n    \"git_blob\": \"03ded138df7b9e9994a3d89b1d5ee49d969ab681\",\n    \"mode\": 420,\n    \"sha256\": \"0644d06ef2f344a66070607b7efd8392db83a1806c9baad0ae73aae8cacc534f\"\n  },\n  \"compatibility/native-linux-clocksource-limits-v1-abi.json\": {\n    \"bytes\": 3702,\n    \"git_blob\": \"8277cfcfef4b4a3c829904240ae68ad3cf244580\",\n    \"mode\": 420,\n    \"sha256\": \"b283d517c5f1b64b8e4faa897d50cb66b9e9a0c36f20dd5e73bfcfcd0be1646f\"\n  },\n  \"compatibility/native-linux-clocksource-limits-v1-linux-source-lock.json\": {\n    \"bytes\": 9995,\n    \"git_blob\": \"716e8fb2cfdd1dbbb079a09f97e78566234c1338\",\n    \"mode\": 420,\n    \"sha256\": \"0e638f0ec7e2e908aefb39253941c6892da3a11b20ebce9e05f76278194e3b1c\"\n  },\n  \"docs/native-linux-clocksource-limits-v1-draft.md\": {\n    \"bytes\": 2405,\n    \"git_blob\": \"821840fc7d312284715f7a2a837af2601375172b\",\n    \"mode\": 420,\n    \"sha256\": \"61dd1b69719c54b2a9d247c48ad46ac79b2510b2347468a1f1b024d0e6fcc342\"\n  },\n  \"docs/native-linux-clocksource-limits-v1-review.md\": {\n    \"bytes\": 2570,\n    \"git_blob\": \"77673c7e85403f0f0c59b128f117944675739b95\",\n    \"mode\": 420,\n    \"sha256\": \"f572deeb05fddc5d5a7094d1fa61332e9e018a3f3c0856d8e6d72629486ce588\"\n  },\n  \"docs/native-linux-clocksource-limits-v1.md\": {\n    \"bytes\": 7265,\n    \"git_blob\": \"1775db00a6cbb93fab2cba3ed141600716cf3e87\",\n    \"mode\": 420,\n    \"sha256\": \"6611c64096bea863e6a40c2ef7d01e1fd31850e37d30e7038eaea123930653fe\"\n  },\n  \"src/linux_clocksource_limits_v1.hepta\": {\n    \"bytes\": 9449,\n    \"git_blob\": \"ae58e8cb1be90044fba17f7ab44b910e8e2701b5\",\n    \"mode\": 420,\n    \"sha256\": \"bf02be46a6e217cbae3748d4bbd839aa98e6e7d8c927ac071e17bbc3fb9a4a0f\"\n  },\n  \"tests/fixtures/linux_clocksource_limits_v1/candidate_author.py.txt\": {\n    \"bytes\": 14196,\n    \"git_blob\": \"4a94dd7054a2fb6e7af21501eb31a174ff84ea8b\",\n    \"mode\": 420,\n    \"sha256\": \"2011ef026a5ae4f11319a4fc49f8ca6c7cad1e7f974a97a31a5e06bc4b55e701\"\n  },\n  \"tests/fixtures/linux_clocksource_limits_v1/linux_clock_mult_shift_v1_text.py.txt\": {\n    \"bytes\": 17917,\n    \"git_blob\": \"0c05b820fd9f5b4a9aed8d81be569991b8fc2c77\",\n    \"mode\": 420,\n    \"sha256\": \"f6e079e3c41110d25709fd6d1d42535827789bae8ff12d62aa7d8a258fec507b\"\n  },\n  \"tests/fixtures/linux_clocksource_limits_v1/linux_ktime_units_v1.hepta.txt\": {\n    \"bytes\": 5278,\n    \"git_blob\": \"6596b3f8b21e83a563569c7aa0aee4a995cccbdd\",\n    \"mode\": 420,\n    \"sha256\": \"79a65870741481189201a10d1cf5eac1d43d267ff88f1868353e16831648f36d\"\n  },\n  \"tests/fixtures/linux_clocksource_limits_v1/literal_goldens.py.txt\": {\n    \"bytes\": 1392,\n    \"git_blob\": \"3453b68afa0652f046293a9aeb1115b0c2e00984\",\n    \"mode\": 420,\n    \"sha256\": \"a719ec9f43014b6ed383b9fa946ecb3bf27dc361565966dc44a53281d9dd3c42\"\n  },\n  \"tests/linux_clocksource_limits_v1_cases.py\": {\n    \"bytes\": 2602,\n    \"git_blob\": \"e7ed52db68a0142d25b636f097f249b0cdc46ee8\",\n    \"mode\": 420,\n    \"sha256\": \"565b1bc42228526fba7995a5cd6fb0f53b92ac453759fc4bb428b63a9082d448\"\n  },\n  \"tests/linux_clocksource_limits_v1_reference.py\": {\n    \"bytes\": 1457,\n    \"git_blob\": \"bfabfdb9ba3060fb8710adf17125cb7ff2f07adb\",\n    \"mode\": 420,\n    \"sha256\": \"e5d8cfa4699f5dc315aac5d9523c5ba8030056441eef145171d9f754db371b9e\"\n  },\n  \"tests/linux_clocksource_limits_v1_text.py\": {\n    \"bytes\": 18178,\n    \"git_blob\": \"9d828bd016cec2769b639bcc35c44853a702015f\",\n    \"mode\": 420,\n    \"sha256\": \"773d5b5da352eb9b2f4babfdb58d69937e97d686fd739694a2b395d84fd24519\"\n  },\n  \"tests/linux_reference/clocksource_limits_locked/arch/x86/include/asm/div64.h\": {\n    \"bytes\": 3113,\n    \"git_blob\": \"8a2d343f977ec788f29104b1fa76c7f3b7576e47\",\n    \"mode\": 420,\n    \"sha256\": \"db53b75a92cb42107f5e7e98fabd6bff05a04720ad110755facaad5eac34a7fb\"\n  },\n  \"tests/linux_reference/clocksource_limits_locked/arch/x86/include/uapi/asm/bitsperlong.h\": {\n    \"bytes\": 321,\n    \"git_blob\": \"5d72c84588388793d0d54a21b8252c48af3347d6\",\n    \"mode\": 420,\n    \"sha256\": \"8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43\"\n  },\n  \"tests/linux_reference/clocksource_limits_locked/include/asm-generic/bitsperlong.h\": {\n    \"bytes\": 1466,\n    \"git_blob\": \"90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0\",\n    \"mode\": 420,\n    \"sha256\": \"58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b\"\n  },\n  \"tests/linux_reference/clocksource_limits_locked/include/asm-generic/div64.h\": {\n    \"bytes\": 6173,\n    \"git_blob\": \"25e7b4b58dcf55a395b9db72e01f2cd220da58a0\",\n    \"mode\": 420,\n    \"sha256\": \"288acb881f07893b78dde25bd9df2185db53442a38dc42de4ece20e34a7ccdb9\"\n  },\n  \"tests/linux_reference/clocksource_limits_locked/include/asm-generic/int-ll64.h\": {\n    \"bytes\": 863,\n    \"git_blob\": \"a248545f1e18ca3919a3971fa2df23ec09194807\",\n    \"mode\": 420,\n    \"sha256\": \"6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a\"\n  },\n  \"tests/linux_reference/clocksource_limits_locked/include/linux/clocksource.h\": {\n    \"bytes\": 11900,\n    \"git_blob\": \"283d7297aa79bf48aafa4c21b3b178f491963c56\",\n    \"mode\": 420,\n    \"sha256\": \"1ee6bfd650f9a7daa0fd566336860a525338046eb9ffa46ebc5762dbf8ce4d97\"\n  },\n  \"tests/linux_reference/clocksource_limits_locked/include/linux/types.h\": {\n    \"bytes\": 7039,\n    \"git_blob\": \"53e0adca4b9fb516e5b7bbcaadeced855fa567b2\",\n    \"mode\": 420,\n    \"sha256\": \"d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6\"\n  },\n  \"tests/linux_reference/clocksource_limits_locked/include/uapi/asm-generic/bitsperlong.h\": {\n    \"bytes\": 1107,\n    \"git_blob\": \"fadb3f857f2855db40dca88333d977e6a51b4c11\",\n    \"mode\": 420,\n    \"sha256\": \"fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6\"\n  },\n  \"tests/linux_reference/clocksource_limits_locked/include/uapi/asm-generic/int-ll64.h\": {\n    \"bytes\": 879,\n    \"git_blob\": \"1ed06964257c384b9a8cb0df90a650d043f8f232\",\n    \"mode\": 420,\n    \"sha256\": \"faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc\"\n  },\n  \"tests/linux_reference/clocksource_limits_locked/include/uapi/linux/types.h\": {\n    \"bytes\": 2035,\n    \"git_blob\": \"48b933938877d95d6c2a412ed2d7b2e62ace2797\",\n    \"mode\": 420,\n    \"sha256\": \"f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd\"\n  },\n  \"tests/linux_reference/clocksource_limits_locked/kernel/time/clocksource.c\": {\n    \"bytes\": 44001,\n    \"git_blob\": \"58c0ca11cdc5a5923632c9ef10e0a9f7cf798fb5\",\n    \"mode\": 420,\n    \"sha256\": \"b5000d02b088d5e6c72a2059d81499daeed0bb488e26e4cbbd7f8364ed89a217\"\n  },\n  \"tests/test_author_linux_clocksource_limits_v1.py\": {\n    \"bytes\": 11853,\n    \"git_blob\": \"db6f6e21f9e3cd0a4bb038f0c46aef02e6164636\",\n    \"mode\": 420,\n    \"sha256\": \"e9e5d8e951d23d2ee77edc06da4cb1c279a079e757fa7f5cd22349e3237ff4a4\"\n  },\n  \"tests/test_linux_clocksource_limits_v1.py\": {\n    \"bytes\": 27823,\n    \"git_blob\": \"99a5b86d72662efad47cf5ce5a1962cf1a503549\",\n    \"mode\": 420,\n    \"sha256\": \"6b0eae8cb44d0f18d8983876443189dcbe5567978220c36233f7049202ac0405\"\n  },\n  \"tools/author_linux_clocksource_limits_v1.py\": {\n    \"bytes\": 45109,\n    \"git_blob\": \"83408a1828d1fa39d19d5a8d2ee31a4655bac09f\",\n    \"mode\": 420,\n    \"sha256\": \"b4f62994e3cf67d12c308e676e6f6abcb0d6e83928a743cb0b62db6f0d7e3a35\"\n  },\n  \"compatibility/native-linux-clockevent-delta2ns-v1-abi.json\": {\n    \"bytes\": 4074,\n    \"git_blob\": \"a3c01cde4d6de3da2b1a5e4f15e5c0fabbd0194b\",\n    \"mode\": 420,\n    \"sha256\": \"c1cbbc88a1cb873c13afb4c5ff30ed994201491d10821830a033cbd9c224e77c\"\n  },\n  \"compatibility/native-linux-clockevent-delta2ns-v1-linux-source-lock.json\": {\n    \"bytes\": 7347,\n    \"git_blob\": \"aa50740eb7bd3bb43a7a22be0969d2c9b01b1aef\",\n    \"mode\": 420,\n    \"sha256\": \"abb9b2838cafc30bb4b29300a95e9e79db0c24ee24395a928b49f17082754712\"\n  },\n  \"src/linux_clockevent_delta2ns_v1.hepta\": {\n    \"bytes\": 10812,\n    \"git_blob\": \"06684abcdbb3ef63b0735bd1695d6684c3b01f22\",\n    \"mode\": 420,\n    \"sha256\": \"ed0866420f25837074a266632ca1f62e283fd00374cebdab5fb5de510afaa56a\"\n  },\n  \"tests/fixtures/linux_clockevent_delta2ns_v1/clock_mult_shift_text.parent.py.txt\": {\n    \"bytes\": 17917,\n    \"git_blob\": \"0c05b820fd9f5b4a9aed8d81be569991b8fc2c77\",\n    \"mode\": 420,\n    \"sha256\": \"f6e079e3c41110d25709fd6d1d42535827789bae8ff12d62aa7d8a258fec507b\"\n  },\n  \"tests/fixtures/linux_clockevent_delta2ns_v1/literal_goldens.py.txt\": {\n    \"bytes\": 1304,\n    \"git_blob\": \"acb9b11f9d07454be793e2fa438356afc9939f14\",\n    \"mode\": 420,\n    \"sha256\": \"0cb1775494b93712e08e9a999fe9b60e68656fe8b340a991ee4d3916a110c59d\"\n  },\n  \"tests/linux_clockevent_delta2ns_v1_cases.py\": {\n    \"bytes\": 3137,\n    \"git_blob\": \"67d3d51ee5e54bf96b8bb1f59125afd1f0d24a20\",\n    \"mode\": 420,\n    \"sha256\": \"68a3802482ff8be301cd7a8d502d7885b3b64676de98884dd5f2e97156ea7de1\"\n  },\n  \"tests/linux_clockevent_delta2ns_v1_reference.py\": {\n    \"bytes\": 1235,\n    \"git_blob\": \"c314eac154549043ee99ef0d2e8fd12d8a5a1a58\",\n    \"mode\": 420,\n    \"sha256\": \"ae41d8a7b0dd37f5dd3e38a100b0abe601a9e3c4cceefc6bc4a9bc66560f26f2\"\n  },\n  \"tests/linux_clockevent_delta2ns_v1_text.py\": {\n    \"bytes\": 18103,\n    \"git_blob\": \"559c4bb60878e55dd732a9ba01b40d36cddffb41\",\n    \"mode\": 420,\n    \"sha256\": \"ca097552c6122cfc85497d191b897744c738218ca92a4b4aa9ae82357eb65bc9\"\n  },\n  \"tests/linux_reference/clockevent_delta2ns_locked/include/linux/clockchips.h\": {\n    \"bytes\": 7833,\n    \"git_blob\": \"6adb72761246d544e73126d3ec4d86fa8650330d\",\n    \"mode\": 420,\n    \"sha256\": \"8416526efa072787513d039d7d5a2cdd234ccdf9c1b6924609c84318a0c569e5\"\n  },\n  \"tests/linux_reference/clockevent_delta2ns_locked/kernel/time/clockevents.c\": {\n    \"bytes\": 21367,\n    \"git_blob\": \"62ad7c000386ec0137fe7457714c938904d6f0d3\",\n    \"mode\": 420,\n    \"sha256\": \"a765e910ff8e0d3d1978b4393d58ad455982dda03b3b8a367d160c065647ece4\"\n  },\n  \"tests/test_linux_clockevent_delta2ns_v1.py\": {\n    \"bytes\": 34032,\n    \"git_blob\": \"a8d60c6b3912562c12f8ae8c177e730d3ab36e75\",\n    \"mode\": 420,\n    \"sha256\": \"f7a649a31c5eddd3b89240dfdbca555d3ba6696b8d5224b0ee60dc748c8ba1e2\"\n  },\n  \"tools/author_linux_clockevent_delta2ns_v1.py\": {\n    \"bytes\": 28128,\n    \"git_blob\": \"8b2dd77addb6d3212714aeb517d48d0d0a113a92\",\n    \"mode\": 420,\n    \"sha256\": \"938cf0863a2c94db2529c33ae44bc087ba739d937885284b4ca133068ff9e295\"\n  }\n}",
    "new": "SOURCE_PIN_TABLE = {\n  \"compatibility/hia-link-disjoint-toolchain-lock.json\": {\n    \"bytes\": 4436,\n    \"mode\": 420,\n    \"sha256\": \"c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04\",\n    \"git_blob\": \"a4b8a2a59ba99c11187cd93c8b0ca402088cd28f\"\n  },\n  \"compatibility/native-linux-jiffies64-v1-abi.json\": {\n    \"bytes\": 8537,\n    \"mode\": 420,\n    \"sha256\": \"9ac3d9eb75358a5a9ef97c400f912e1d57f0953d23a1ee7611fdb927f08efe0c\",\n    \"git_blob\": \"e74305e0da57fde8f6985e6f80996251d2d85c68\"\n  },\n  \"compatibility/native-linux-ktime-order-v1-abi.json\": {\n    \"bytes\": 5078,\n    \"mode\": 420,\n    \"sha256\": \"3be4b1315f3acdcd9bb9d19f2fff206c11e576c1dc1d7ce5cce03dc9d36186e8\",\n    \"git_blob\": \"327b01bd195d4e446e854519caeed5394ee3a0f4\"\n  },\n  \"compatibility/native-linux-ktime-order-v1-linux-source-lock.json\": {\n    \"bytes\": 4592,\n    \"mode\": 420,\n    \"sha256\": \"8c1bf201044020303973b890cff38c7f49ffc225c4152da9a6c9a4ee0f8ef1d1\",\n    \"git_blob\": \"d458c19067be5885d77e7ead58beae2fdc7f4793\"\n  },\n  \"docs/native-linux-ktime-order-v1.md\": {\n    \"bytes\": 7119,\n    \"mode\": 420,\n    \"sha256\": \"0e2c861b8007c0a7d942eb07166673cfa72c974ee256716809fb4d56d573c536\",\n    \"git_blob\": \"dc5923f9112cf11d1db98c829ea50e52bca86bb2\"\n  },\n  \"src/linux_ktime_order_v1.hepta\": {\n    \"bytes\": 1589,\n    \"mode\": 420,\n    \"sha256\": \"dd79981d3932688d9b459a699bbdd5470b4e36e4c980f0a947d972c5a113e5ce\",\n    \"git_blob\": \"75c9d406932ce08f9b860eca087eb98d181d1707\"\n  },\n  \"src/linux_time64_values_v1.hepta\": {\n    \"bytes\": 19589,\n    \"mode\": 420,\n    \"sha256\": \"5c774fd235bb253655835e7237235f3e8dc3f885b59708d52edfcb4fd84982f1\",\n    \"git_blob\": \"e47232fcc904c97aa5c8feffaf68f7e855a2cfc0\"\n  },\n  \"tests/linux_ktime_order_v1_cases.py\": {\n    \"bytes\": 3254,\n    \"mode\": 420,\n    \"sha256\": \"3f22a68985981a8606910db617af8e4bd2156f62cd72d5315ea51f1a0dc8425c\",\n    \"git_blob\": \"0e111c071d65ee6df8a0d1e4b19fc0ea2ba42374\"\n  },\n  \"tests/linux_ktime_order_v1_reference.py\": {\n    \"bytes\": 1701,\n    \"mode\": 420,\n    \"sha256\": \"89a0cfbb296b85d14cd462cd147e55fbc3a2729e2081aaa1f64d95101edebf95\",\n    \"git_blob\": \"cca16992976d79fc277cb335b28f927390863e7b\"\n  },\n  \"tests/linux_ktime_order_v1_text.py\": {\n    \"bytes\": 10415,\n    \"mode\": 420,\n    \"sha256\": \"7a2493c084239f2efbee2ddce5a204fa4008d2bed76b7e30310a1ea0591f8403\",\n    \"git_blob\": \"b3a2966ff488aa31e6b71286f534ff658a8d62ee\"\n  },\n  \"tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h\": {\n    \"bytes\": 863,\n    \"mode\": 420,\n    \"sha256\": \"6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a\",\n    \"git_blob\": \"a248545f1e18ca3919a3971fa2df23ec09194807\"\n  },\n  \"tests/linux_reference/ktime_units_locked/include/linux/ktime.h\": {\n    \"bytes\": 5542,\n    \"mode\": 420,\n    \"sha256\": \"760577ab19ee8552aeb822ae1a1114b0caa3b5e6e821063eb52b1fc4f2d6816a\",\n    \"git_blob\": \"f247e564602fcc0614d8f1cf08e340dfa280c381\"\n  },\n  \"tests/linux_reference/ktime_units_locked/include/linux/types.h\": {\n    \"bytes\": 7039,\n    \"mode\": 420,\n    \"sha256\": \"d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6\",\n    \"git_blob\": \"53e0adca4b9fb516e5b7bbcaadeced855fa567b2\"\n  },\n  \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h\": {\n    \"bytes\": 879,\n    \"mode\": 420,\n    \"sha256\": \"faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc\",\n    \"git_blob\": \"1ed06964257c384b9a8cb0df90a650d043f8f232\"\n  },\n  \"tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h\": {\n    \"bytes\": 2035,\n    \"mode\": 420,\n    \"sha256\": \"f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd\",\n    \"git_blob\": \"48b933938877d95d6c2a412ed2d7b2e62ace2797\"\n  },\n  \"tests/test_linux_ktime_order_v1_models.py\": {\n    \"bytes\": 16800,\n    \"mode\": 420,\n    \"sha256\": \"4a871fe6ba01fbe26a8bd06b45a749cd90884c369f3d3fd1e192cfafa54b8828\",\n    \"git_blob\": \"3a67c6fb2875b6b08a6dd8ef9ebbec339f519068\"\n  },\n  \"tools/author_linux_ktime_order_v1.py\": {\n    \"bytes\": 16489,\n    \"mode\": 420,\n    \"sha256\": \"89fa315d31c89f45d4fc424558464c38c292423afc943cc5c6c35b4ca6b3c7a4\",\n    \"git_blob\": \"fb1bd8dc157ab1cdc1145e2fa9775ed735787060\"\n  },\n  \"compatibility/native-linux-ktime-set-v1-abi.json\": {\n    \"bytes\": 1981,\n    \"mode\": 420,\n    \"sha256\": \"30c4f7be43bd93604a59b25cb3bde00af7680b60d40f56a7e75e465bdf44ec96\",\n    \"git_blob\": \"e8d424ab770064e6b2fc53418294469375e52a68\"\n  },\n  \"compatibility/native-linux-ktime-set-v1-linux-source-lock.json\": {\n    \"bytes\": 8685,\n    \"mode\": 420,\n    \"sha256\": \"f136a71f9b7150170832ac7f6d318cb6a343b031d6c4b4953f4e04a4d6073b2c\",\n    \"git_blob\": \"1fcea1a714d3d8570c1072dd96b2dc4f5d9263c1\"\n  },\n  \"docs/native-linux-ktime-set-v1.md\": {\n    \"bytes\": 2849,\n    \"mode\": 420,\n    \"sha256\": \"daccfe54f68e861fab294a7e21d8f08cd5cb374dd2c4cfaa6715038c63d669d8\",\n    \"git_blob\": \"d79527697f3b5fed085db890309e7ab4bca096d8\"\n  },\n  \"src/linux_ktime_set_v1.hepta\": {\n    \"bytes\": 783,\n    \"mode\": 420,\n    \"sha256\": \"a92c713d265e1d10cfbbf9a3f99e00b7bbbf2eb1aeb21984836c44acfd825d2e\",\n    \"git_blob\": \"7a8d29052afeaf15b689fadb4c88492e9b14e909\"\n  },\n  \"tests/fixtures/linux_ktime_units_v1/generate_hia_selfhost.py.txt\": {\n    \"bytes\": 86483,\n    \"mode\": 420,\n    \"sha256\": \"3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0\",\n    \"git_blob\": \"5a509c2592420c6fcb869be2dc41da2e1630a419\"\n  },\n  \"tests/fixtures/linux_ktime_units_v1/hia_selfhost_signed.py.txt\": {\n    \"bytes\": 3642,\n    \"mode\": 420,\n    \"sha256\": \"eb3140aed200e975f613b68b9e4d386dd3a8343596439dfa747646e93c40b555\",\n    \"git_blob\": \"d831a704c6e21eb9d2bcf145d18a229c53916b5d\"\n  },\n  \"tests/linux_ktime_set_v1_cases.py\": {\n    \"bytes\": 1888,\n    \"mode\": 420,\n    \"sha256\": \"b3d27e169eba64f328a7317614bd8a65ca5e1639d154dda2eac54dfc02ede39d\",\n    \"git_blob\": \"18ecc46f1d93d895ba77cd945788a4ecfbabb136\"\n  },\n  \"tests/linux_ktime_set_v1_reference.py\": {\n    \"bytes\": 958,\n    \"mode\": 420,\n    \"sha256\": \"7ce0a5bc12e841a68cb168744ef74a6059175f70b9e9908f393ee38402bb654c\",\n    \"git_blob\": \"e4f0e46cf1c2e41f0fa3373c2307d1f578e851a3\"\n  },\n  \"tests/linux_ktime_set_v1_text.py\": {\n    \"bytes\": 10458,\n    \"mode\": 420,\n    \"sha256\": \"90ade3e48d5f3775c3b70b398daf9fad7fa62d6c93f88ac5fbf1c716bd0ddc95\",\n    \"git_blob\": \"2a907e45adbe54dc8f18d6edd48cb3c3694c739c\"\n  },\n  \"tests/linux_reference/ktime_delta_locked/Documentation/atomic_t.txt\": {\n    \"bytes\": 10220,\n    \"mode\": 420,\n    \"sha256\": \"717673f723f57ea07ca03d919e2a21e8fc2ce8c8808d3a1c6a9c36ae79885fe0\",\n    \"git_blob\": \"bee3b1bca9a7b46bcf9911f036c3280e77b4405a\"\n  },\n  \"tests/linux_reference/ktime_delta_locked/Makefile\": {\n    \"bytes\": 81061,\n    \"mode\": 420,\n    \"sha256\": \"a22fc6cb004a4379d2675514a9b90d3a13798d1d9284690ca80253b54c4a8d77\",\n    \"git_blob\": \"05c5b682ad50889915dcd3dd242e9eb00ae5d4a8\"\n  },\n  \"tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h\": {\n    \"bytes\": 321,\n    \"mode\": 420,\n    \"sha256\": \"8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43\",\n    \"git_blob\": \"5d72c84588388793d0d54a21b8252c48af3347d6\"\n  },\n  \"tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h\": {\n    \"bytes\": 1466,\n    \"mode\": 420,\n    \"sha256\": \"58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b\",\n    \"git_blob\": \"90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0\"\n  },\n  \"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h\": {\n    \"bytes\": 1107,\n    \"mode\": 420,\n    \"sha256\": \"fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6\",\n    \"git_blob\": \"fadb3f857f2855db40dca88333d977e6a51b4c11\"\n  },\n  \"tests/linux_reference/ktime_units_locked/include/vdso/time64.h\": {\n    \"bytes\": 426,\n    \"mode\": 420,\n    \"sha256\": \"7bea2fb74771207f25d0d7659867388c65b74479e0aa7903c4ad0c7e8fac5834\",\n    \"git_blob\": \"b40cfa2aa33c8dea1aa431cdf7af97ab45b7f9fb\"\n  },\n  \"tests/linux_reference/time64_locked/include/linux/time64.h\": {\n    \"bytes\": 4793,\n    \"mode\": 420,\n    \"sha256\": \"4cc08243de589f85df68411aa998af561e77fb7c3ed024dfc2ed7738606ce1b1\",\n    \"git_blob\": \"9934331c7b86b7fb981c7aec0494ac2f5e72977e\"\n  },\n  \"tests/test_linux_ktime_set_v1.py\": {\n    \"bytes\": 15711,\n    \"mode\": 420,\n    \"sha256\": \"418b0aea1cce30ea2ef613da7ef487c2fc0aaf4787fede804b17612c2f143fc7\",\n    \"git_blob\": \"2bee0808394e004c25486ea62ac59f9a2cf6a162\"\n  },\n  \"tools/author_linux_ktime_set_v1.py\": {\n    \"bytes\": 17333,\n    \"mode\": 420,\n    \"sha256\": \"1129dc062be42f3db083ddd5c8d9fd437a3a5d765e663e3c3bf939f9b6dcd03f\",\n    \"git_blob\": \"a85546e2cf12bb09ae96f5358ccdece414d94fb8\"\n  },\n  \"compatibility/native-linux-ktime-add-safe-v1-abi.json\": {\n    \"bytes\": 1823,\n    \"mode\": 420,\n    \"sha256\": \"dd42312729fb78557c8a03dc646c9039bf31c04c1c2d902770e3021701342110\",\n    \"git_blob\": \"fd382934400a01c92e82bd1309508b84a5634396\"\n  },\n  \"compatibility/native-linux-ktime-add-safe-v1-linux-source-lock.json\": {\n    \"bytes\": 8256,\n    \"mode\": 420,\n    \"sha256\": \"4ef6fe7ba245cd8ab38f1f6eae49462c89478005ca697e0181f518f0dbe10097\",\n    \"git_blob\": \"df82d3a449b766c06291ef2b9ec5e224c851d4ec\"\n  },\n  \"docs/native-linux-ktime-add-safe-v1.md\": {\n    \"bytes\": 6259,\n    \"mode\": 420,\n    \"sha256\": \"c8314cc64125ede64a8f8051c28382460c5cbe4ef6f2d71bff08d1483574df02\",\n    \"git_blob\": \"7fc095084ae6fba563aac9f1a663545a5151356b\"\n  },\n  \"src/linux_ktime_add_safe_v1.hepta\": {\n    \"bytes\": 1188,\n    \"mode\": 420,\n    \"sha256\": \"e00c810fb366814c6f401cfbaece8d8b17390704a6defe66f98b6244e27650d0\",\n    \"git_blob\": \"4e53a2202828dd3503eb8a18dbed42c368c47b97\"\n  },\n  \"tests/linux_ktime_add_safe_v1_cases.py\": {\n    \"bytes\": 1776,\n    \"mode\": 420,\n    \"sha256\": \"f8fa680b81783265c6c3b62b84f84949c73734d0b916d798fca6c727304ddbfe\",\n    \"git_blob\": \"4dfc94c5747061dc3f2d9005372f56a77128d77d\"\n  },\n  \"tests/linux_ktime_add_safe_v1_reference.py\": {\n    \"bytes\": 899,\n    \"mode\": 420,\n    \"sha256\": \"a169726d4f9b5193bab5d968fb0cf05a9cc56f488128007e9755b0e13d8d6494\",\n    \"git_blob\": \"2fb4906dff979ba8cebe16ced915663837af124b\"\n  },\n  \"tests/linux_ktime_add_safe_v1_text.py\": {\n    \"bytes\": 10319,\n    \"mode\": 420,\n    \"sha256\": \"696abcbfc48dff698244c8d74a119d442d057020473326d019149cbbe81f9c0d\",\n    \"git_blob\": \"946c2b7b371eeb6470b4ac9e96a7c67602f87718\"\n  },\n  \"tests/linux_reference/ktime_add_safe_locked/kernel/time/hrtimer.c\": {\n    \"bytes\": 79019,\n    \"mode\": 420,\n    \"sha256\": \"c0d90e9ca887aade1f4173b8a1ba0f24464bcc458cc18472bd6652bd60c93991\",\n    \"git_blob\": \"cbf1693c86b3873f6ac5ed04bae7edccee485f88\"\n  },\n  \"tests/test_linux_ktime_add_safe_v1.py\": {\n    \"bytes\": 16283,\n    \"mode\": 420,\n    \"sha256\": \"3293db2044729044df17309296d6e312e7ca35c1d31ce70cd4a2beab703d0709\",\n    \"git_blob\": \"a100cbaa630b8983688491def3785d2188cb734f\"\n  },\n  \"tools/author_linux_ktime_add_safe_v1.py\": {\n    \"bytes\": 17133,\n    \"mode\": 420,\n    \"sha256\": \"ce3c8fb2010e54c6d79f45c109e1c0ae6ed04b9a4fd5d9691f03d7251e1d90b2\",\n    \"git_blob\": \"b357d7a79a4e66dff6cf2718a0490c4df2909e8d\"\n  },\n  \"compatibility/native-linux-ktime-delta-v1-abi.json\": {\n    \"bytes\": 7113,\n    \"mode\": 420,\n    \"sha256\": \"1fe140a81a2c792ef9b89daf91f0fb73bbfa3dd7966c5524817356c99667b6eb\",\n    \"git_blob\": \"b39dca8faf6a7acbc44ae188673929118eaf7a05\"\n  },\n  \"compatibility/native-linux-ktime-delta-v1-linux-source-lock.json\": {\n    \"bytes\": 6780,\n    \"mode\": 420,\n    \"sha256\": \"0f8391ab88c0e3d9c388f5784ad4835af556634b1946c684bc95b67df7068ad3\",\n    \"git_blob\": \"1ba54abcc85a8e65393874f027d2ff1754bfb0b1\"\n  },\n  \"compatibility/native-linux-ktime-units-v1-abi.json\": {\n    \"bytes\": 5845,\n    \"mode\": 420,\n    \"sha256\": \"98865ba52eb5dabfde8b2ec0251a0907b95cab3760ffffec03caeb8262e3c312\",\n    \"git_blob\": \"cb580b9b44493a3af2bf58a7c5441c7169070ab3\"\n  },\n  \"docs/native-linux-ktime-delta-v1.md\": {\n    \"bytes\": 7844,\n    \"mode\": 420,\n    \"sha256\": \"870a42c210c76f267ecc9e97170b651ac9481349eed893ca5b44bc6622e84421\",\n    \"git_blob\": \"a4a91aa5a8ff02ca1bb756c5a72a84c334c3fe24\"\n  },\n  \"src/linux_ktime_delta_v1.hepta\": {\n    \"bytes\": 5776,\n    \"mode\": 420,\n    \"sha256\": \"0d1cb950649d913f66f0aecfdb9a20c143842ea7ae7010e42ab4f8c25fc8ce2e\",\n    \"git_blob\": \"768d887f966b3dae1214a7a60f8858dee6251fa5\"\n  },\n  \"src/linux_ktime_units_v1.hepta\": {\n    \"bytes\": 5278,\n    \"mode\": 420,\n    \"sha256\": \"79a65870741481189201a10d1cf5eac1d43d267ff88f1868353e16831648f36d\",\n    \"git_blob\": \"6596b3f8b21e83a563569c7aa0aee4a995cccbdd\"\n  },\n  \"tests/fixtures/linux_ktime_delta_v1/generate_hia_selfhost.py.txt\": {\n    \"bytes\": 86483,\n    \"mode\": 420,\n    \"sha256\": \"3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0\",\n    \"git_blob\": \"5a509c2592420c6fcb869be2dc41da2e1630a419\"\n  },\n  \"tests/fixtures/linux_ktime_delta_v1/hia_selfhost_signed.py.txt\": {\n    \"bytes\": 3642,\n    \"mode\": 420,\n    \"sha256\": \"eb3140aed200e975f613b68b9e4d386dd3a8343596439dfa747646e93c40b555\",\n    \"git_blob\": \"d831a704c6e21eb9d2bcf145d18a229c53916b5d\"\n  },\n  \"tests/fixtures/linux_ktime_delta_v1/units_interpreter.py.txt\": {\n    \"bytes\": 12525,\n    \"mode\": 420,\n    \"sha256\": \"ebeb0a0ce499d858d5c704e6bd4bd98a19ecb8d39e8d852a02ff292284a6b1e8\",\n    \"git_blob\": \"2ad646632fb785ad0b105103596a2380d41f731d\"\n  },\n  \"tests/linux_ktime_delta_v1_cases.py\": {\n    \"bytes\": 4413,\n    \"mode\": 420,\n    \"sha256\": \"4393f3a311ad8636ec5ac26721eae6d424a59f20cad3569182d942c795387e68\",\n    \"git_blob\": \"4c7289de026ebef8925742426fb70cf6985dae50\"\n  },\n  \"tests/linux_ktime_delta_v1_interpreter.py\": {\n    \"bytes\": 12586,\n    \"mode\": 420,\n    \"sha256\": \"f4054514b03f75e3c4f22bf7fe4af408c497e71b3ab7456c469520efa9a46b70\",\n    \"git_blob\": \"188b17d901bb1f500d3da285d8ce9e8b28b9d9c4\"\n  },\n  \"tests/linux_ktime_delta_v1_reference.py\": {\n    \"bytes\": 2471,\n    \"mode\": 420,\n    \"sha256\": \"625bf0567ac65fc93a25070fda19bc772a9693e519561c185ce547381d399327\",\n    \"git_blob\": \"4f64f17e8735e67b4b186a68d943412add5742f7\"\n  },\n  \"tests/linux_reference/ktime_delta_locked/Documentation/core-api/wrappers/atomic_t.rst\": {\n    \"bytes\": 321,\n    \"mode\": 420,\n    \"sha256\": \"80a32b6b052d30b3ae87b500275e2f5b8b3243ee5e91cea9ad5909b21bdd7b10\",\n    \"git_blob\": \"ed109a964c778914d0b1641d201f65cb6e94ea8c\"\n  },\n  \"tests/linux_reference/ktime_delta_locked/arch/x86/include/uapi/asm/bitsperlong.h\": {\n    \"bytes\": 321,\n    \"mode\": 420,\n    \"sha256\": \"8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43\",\n    \"git_blob\": \"5d72c84588388793d0d54a21b8252c48af3347d6\"\n  },\n  \"tests/linux_reference/ktime_delta_locked/include/asm-generic/bitsperlong.h\": {\n    \"bytes\": 1466,\n    \"mode\": 420,\n    \"sha256\": \"58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b\",\n    \"git_blob\": \"90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0\"\n  },\n  \"tests/linux_reference/ktime_delta_locked/include/asm-generic/int-ll64.h\": {\n    \"bytes\": 863,\n    \"mode\": 420,\n    \"sha256\": \"6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a\",\n    \"git_blob\": \"a248545f1e18ca3919a3971fa2df23ec09194807\"\n  },\n  \"tests/linux_reference/ktime_delta_locked/include/linux/ktime.h\": {\n    \"bytes\": 5542,\n    \"mode\": 420,\n    \"sha256\": \"760577ab19ee8552aeb822ae1a1114b0caa3b5e6e821063eb52b1fc4f2d6816a\",\n    \"git_blob\": \"f247e564602fcc0614d8f1cf08e340dfa280c381\"\n  },\n  \"tests/linux_reference/ktime_delta_locked/include/linux/types.h\": {\n    \"bytes\": 7039,\n    \"mode\": 420,\n    \"sha256\": \"d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6\",\n    \"git_blob\": \"53e0adca4b9fb516e5b7bbcaadeced855fa567b2\"\n  },\n  \"tests/linux_reference/ktime_delta_locked/include/uapi/asm-generic/bitsperlong.h\": {\n    \"bytes\": 1107,\n    \"mode\": 420,\n    \"sha256\": \"fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6\",\n    \"git_blob\": \"fadb3f857f2855db40dca88333d977e6a51b4c11\"\n  },\n  \"tests/linux_reference/ktime_delta_locked/include/uapi/asm-generic/int-ll64.h\": {\n    \"bytes\": 879,\n    \"mode\": 420,\n    \"sha256\": \"faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc\",\n    \"git_blob\": \"1ed06964257c384b9a8cb0df90a650d043f8f232\"\n  },\n  \"tests/linux_reference/ktime_delta_locked/include/uapi/linux/types.h\": {\n    \"bytes\": 2035,\n    \"mode\": 420,\n    \"sha256\": \"f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd\",\n    \"git_blob\": \"48b933938877d95d6c2a412ed2d7b2e62ace2797\"\n  },\n  \"tests/linux_reference/ktime_delta_locked/include/vdso/time64.h\": {\n    \"bytes\": 426,\n    \"mode\": 420,\n    \"sha256\": \"7bea2fb74771207f25d0d7659867388c65b74479e0aa7903c4ad0c7e8fac5834\",\n    \"git_blob\": \"b40cfa2aa33c8dea1aa431cdf7af97ab45b7f9fb\"\n  },\n  \"tests/test_author_linux_ktime_delta_v1.py\": {\n    \"bytes\": 11257,\n    \"mode\": 420,\n    \"sha256\": \"946cf67e9e75be732dd5445007dc66a74569f58e64d28ac591252f820514dea7\",\n    \"git_blob\": \"83e5ce5724208c5133cf64613c26c3668d8ec421\"\n  },\n  \"tests/test_linux_ktime_delta_v1_models.py\": {\n    \"bytes\": 13936,\n    \"mode\": 420,\n    \"sha256\": \"79bd23bef1f07b5435524c4ffb76a802ee4019de70f3225fc70b08b36a37f1ae\",\n    \"git_blob\": \"81bc3b183beb4f9415204b99de3c12d4aabde9a6\"\n  },\n  \"tools/author_linux_ktime_delta_v1.py\": {\n    \"bytes\": 21993,\n    \"mode\": 420,\n    \"sha256\": \"bf6fe9c7bf76ad218166429bbb2e3915eea8c4640c644b4d1e3bfc743ac8fd61\",\n    \"git_blob\": \"bb1bdf010bfb6262e264d1151ebc51114c3262a7\"\n  },\n  \"compatibility/native-linux-clocksource-delta-v1-abi.json\": {\n    \"bytes\": 1958,\n    \"mode\": 420,\n    \"sha256\": \"84573af68ef30e0cec5a2a32e6cdbe562c8560554c152f68ebcb00a877922ac1\",\n    \"git_blob\": \"b5236dfdd598d39976c6779da83df2c9500edcc8\"\n  },\n  \"compatibility/native-linux-clocksource-delta-v1-linux-source-lock.json\": {\n    \"bytes\": 5296,\n    \"mode\": 420,\n    \"sha256\": \"9b750b830970bef7435ca2bbbf8b08d0bf157339e5fec87031f22692622fde33\",\n    \"git_blob\": \"c9601754106462255eb62f87aa3526e45b4e1ca5\"\n  },\n  \"docs/native-linux-clocksource-delta-v1.md\": {\n    \"bytes\": 2644,\n    \"mode\": 420,\n    \"sha256\": \"9b08bfa83aa6d833e689dfdd78541902d5d76051cbfdfbf09018e4b21bda1fdf\",\n    \"git_blob\": \"e7299be4a364b72cb98db32b6665d7a237ee6732\"\n  },\n  \"src/linux_clocksource_delta_v1.hepta\": {\n    \"bytes\": 546,\n    \"mode\": 420,\n    \"sha256\": \"7ecf689a3ca07103c61ffcf28ec084d24f23cf8e78c908f5a279c04f64c2b83f\",\n    \"git_blob\": \"8d8d4ee7d3db4efe763b5f53ae9567dbccfdb3e7\"\n  },\n  \"tests/linux_clocksource_delta_v1_cases.py\": {\n    \"bytes\": 1864,\n    \"mode\": 420,\n    \"sha256\": \"32ce5a75e11dd10e60faaf203bcb97f9c263ecf9b9c22c11eccc80426f811f74\",\n    \"git_blob\": \"2cbe7b5c86b66044911662cb73d16446f5126470\"\n  },\n  \"tests/linux_clocksource_delta_v1_reference.py\": {\n    \"bytes\": 1122,\n    \"mode\": 420,\n    \"sha256\": \"eab108bd4b6373f16a4d92ddadf8a500faeacd3162cffd252bab83b55e73a07b\",\n    \"git_blob\": \"d20a66b077da20b0ca88f1848b89494cf1679cb1\"\n  },\n  \"tests/linux_clocksource_delta_v1_text.py\": {\n    \"bytes\": 10576,\n    \"mode\": 420,\n    \"sha256\": \"f220c5fa5038b0608c516ea14549bebf284ffcc69775be6c7fdcb13835a8266e\",\n    \"git_blob\": \"898281b8e0fa1b658c305a270a4d57895ebd4b12\"\n  },\n  \"tests/linux_reference/clocksource_delta_locked/kernel/time/timekeeping_internal.h\": {\n    \"bytes\": 1579,\n    \"mode\": 420,\n    \"sha256\": \"191768f481fb5bbf1ca6e146332e8fdd80df3a0fa0d7185b8f370d4b23b50b83\",\n    \"git_blob\": \"6d719b8e5ea2d5516948ddb1ac3bba291b50b8ba\"\n  },\n  \"tests/test_linux_clocksource_delta_v1.py\": {\n    \"bytes\": 14819,\n    \"mode\": 420,\n    \"sha256\": \"da53dc5f953b7675456ceed495362dd7184ee49007aff0b98b1e10152ebcbbe8\",\n    \"git_blob\": \"6366bc3b5b280bf5e2ceecf72bb97b033250a7ca\"\n  },\n  \"tools/author_linux_clocksource_delta_v1.py\": {\n    \"bytes\": 14136,\n    \"mode\": 420,\n    \"sha256\": \"570ac1de2b491bd34b5c244a935237ad1eb1a095f2b0dbf889e7d2e823cb478e\",\n    \"git_blob\": \"17eb8b57517789bab0993a4ead7550fa499fde48\"\n  },\n  \"compatibility/native-linux-clocksource-cyc2ns-v1-abi.json\": {\n    \"bytes\": 2973,\n    \"mode\": 420,\n    \"sha256\": \"bed9b165a1c7ca5e3105d56f7239d6a3ddb829426d9e7e2d09b589cdce4a4150\",\n    \"git_blob\": \"bb6b38d8b9ecb3ebb8f195247ce8ba5a63d53500\"\n  },\n  \"compatibility/native-linux-clocksource-cyc2ns-v1-linux-source-lock.json\": {\n    \"bytes\": 5298,\n    \"mode\": 420,\n    \"sha256\": \"343a88812d559157e098a84ea0af85ebce3179e8f7f2ab6db3786bdce74cb14c\",\n    \"git_blob\": \"9de6dd9520106f10184076fedc438be8d8f197f5\"\n  },\n  \"docs/native-linux-clocksource-cyc2ns-v1.md\": {\n    \"bytes\": 7006,\n    \"mode\": 420,\n    \"sha256\": \"2c706f54639f1af80ccc184c8e31cf58e9e621b1b1cd6f1fe68873a164796bd7\",\n    \"git_blob\": \"553bdbd844eff25d49d9981e1c745eb745a3ea1e\"\n  },\n  \"src/linux_clocksource_cyc2ns_v1.hepta\": {\n    \"bytes\": 3211,\n    \"mode\": 420,\n    \"sha256\": \"9bf22d6e01e0fc6b70f6c8f1b9ef84989212a9b5bf7f1dcdcce7cd652bfdaec6\",\n    \"git_blob\": \"e750186f18bfbd4c9b5db7e8a6991291c17f4e3e\"\n  },\n  \"tests/linux_clocksource_cyc2ns_v1_cases.py\": {\n    \"bytes\": 2777,\n    \"mode\": 420,\n    \"sha256\": \"91b257542cd6a6571185f8399fb39f9c871837acee6b4a70146d98c7b5bad6b9\",\n    \"git_blob\": \"ac782f53bba52ea87aa9e17e00136189eead2cd7\"\n  },\n  \"tests/linux_clocksource_cyc2ns_v1_reference.py\": {\n    \"bytes\": 1494,\n    \"mode\": 420,\n    \"sha256\": \"c44ada1071d18ce5e3ef03c1dd4abb05eced3a742fda0ab2cbf3f432cd8aa531\",\n    \"git_blob\": \"2b2b75b8ad445206f80c24199ac2b85fd0a4c5c3\"\n  },\n  \"tests/linux_clocksource_cyc2ns_v1_text.py\": {\n    \"bytes\": 13476,\n    \"mode\": 420,\n    \"sha256\": \"11197b8afd8f6808f70814048968fc4f294ba4065e7e9ae6c8af6434395cc5c3\",\n    \"git_blob\": \"eb5c47d4fda3972517bf62c676fcf30f2bc0f705\"\n  },\n  \"tests/linux_reference/clocksource_cyc2ns_locked/include/linux/clocksource.h\": {\n    \"bytes\": 11900,\n    \"mode\": 420,\n    \"sha256\": \"1ee6bfd650f9a7daa0fd566336860a525338046eb9ffa46ebc5762dbf8ce4d97\",\n    \"git_blob\": \"283d7297aa79bf48aafa4c21b3b178f491963c56\"\n  },\n  \"tests/test_linux_clocksource_cyc2ns_v1.py\": {\n    \"bytes\": 27543,\n    \"mode\": 420,\n    \"sha256\": \"5903ad759cebc5779eee29d791b295cec3b366c4c2b49075933693b18583b021\",\n    \"git_blob\": \"1a2b99a94760fa942e415792258f988a723835a7\"\n  },\n  \"tools/author_linux_clocksource_cyc2ns_v1.py\": {\n    \"bytes\": 19766,\n    \"mode\": 420,\n    \"sha256\": \"d7533a149f8b116c2a5ad5242c13557c2c4fedcc52c8a64e99e5f4c382f647c4\",\n    \"git_blob\": \"b97fa4f9c8b64f8576873ed9db19149e17f481ba\"\n  },\n  \"compatibility/native-linux-clock-mult-shift-v1-abi.json\": {\n    \"bytes\": 3735,\n    \"git_blob\": \"d3f13e96524fe2085a94da579207de3e276de3c8\",\n    \"mode\": 420,\n    \"sha256\": \"6d9e86d5796ae04de47c6066a452d861921fe0c6a375cefbdc4e006fccf3375f\"\n  },\n  \"compatibility/native-linux-clock-mult-shift-v1-linux-source-lock.json\": {\n    \"bytes\": 7240,\n    \"git_blob\": \"8611377037a057108caf29df0a557b143463c379\",\n    \"mode\": 420,\n    \"sha256\": \"6440e87bd41007ebe63a8ff5ca97aa5af724d7899a36fb4931932be3ef25006e\"\n  },\n  \"docs/native-linux-clock-mult-shift-v1.md\": {\n    \"bytes\": 6741,\n    \"git_blob\": \"ebc3abdf5e9d68554b1bd1a3b788cabf9b7dd148\",\n    \"mode\": 420,\n    \"sha256\": \"ff52d0ee8c5a67f4459de0793fc000bb12a25b2f542a44122919cb56fa56fcb6\"\n  },\n  \"src/linux_clock_mult_shift_v1.hepta\": {\n    \"bytes\": 7477,\n    \"git_blob\": \"7e7b7566ef3f00537c5babc121589009bb2ca459\",\n    \"mode\": 420,\n    \"sha256\": \"89c205de952eff96722cbe0d596080c013a66def2e87b147e42d673a3eb690b8\"\n  },\n  \"tests/fixtures/linux_clock_mult_shift_v1/linux_ktime_units_v1.hepta.txt\": {\n    \"bytes\": 5278,\n    \"git_blob\": \"6596b3f8b21e83a563569c7aa0aee4a995cccbdd\",\n    \"mode\": 420,\n    \"sha256\": \"79a65870741481189201a10d1cf5eac1d43d267ff88f1868353e16831648f36d\"\n  },\n  \"tests/linux_clock_mult_shift_v1_cases.py\": {\n    \"bytes\": 1878,\n    \"git_blob\": \"f07e587a52ca8e573c9b0bb79b4b18833ef5aee2\",\n    \"mode\": 420,\n    \"sha256\": \"7ce0b434f180da6f319f88517af09f472d1873e4609d9706a1a6bf36b0f68d24\"\n  },\n  \"tests/linux_clock_mult_shift_v1_reference.py\": {\n    \"bytes\": 1554,\n    \"git_blob\": \"8a07c814c2b8bc602c8b06dece66e48fa24ee806\",\n    \"mode\": 420,\n    \"sha256\": \"f5e2388c0ae41db17e69033e6fd705c6f490f634b34cf43fa0d537a03a18329a\"\n  },\n  \"tests/linux_clock_mult_shift_v1_text.py\": {\n    \"bytes\": 17917,\n    \"git_blob\": \"0c05b820fd9f5b4a9aed8d81be569991b8fc2c77\",\n    \"mode\": 420,\n    \"sha256\": \"f6e079e3c41110d25709fd6d1d42535827789bae8ff12d62aa7d8a258fec507b\"\n  },\n  \"tests/linux_reference/clock_mult_shift_locked/arch/x86/include/asm/div64.h\": {\n    \"bytes\": 3113,\n    \"git_blob\": \"8a2d343f977ec788f29104b1fa76c7f3b7576e47\",\n    \"mode\": 420,\n    \"sha256\": \"db53b75a92cb42107f5e7e98fabd6bff05a04720ad110755facaad5eac34a7fb\"\n  },\n  \"tests/linux_reference/clock_mult_shift_locked/include/asm-generic/div64.h\": {\n    \"bytes\": 6173,\n    \"git_blob\": \"25e7b4b58dcf55a395b9db72e01f2cd220da58a0\",\n    \"mode\": 420,\n    \"sha256\": \"288acb881f07893b78dde25bd9df2185db53442a38dc42de4ece20e34a7ccdb9\"\n  },\n  \"tests/linux_reference/clock_mult_shift_locked/kernel/time/clocksource.c\": {\n    \"bytes\": 44001,\n    \"git_blob\": \"58c0ca11cdc5a5923632c9ef10e0a9f7cf798fb5\",\n    \"mode\": 420,\n    \"sha256\": \"b5000d02b088d5e6c72a2059d81499daeed0bb488e26e4cbbd7f8364ed89a217\"\n  },\n  \"tests/test_author_linux_clock_mult_shift_v1.py\": {\n    \"bytes\": 9858,\n    \"git_blob\": \"4e8b15359ccbb4643f4d8f7e6c069ad8b1765841\",\n    \"mode\": 420,\n    \"sha256\": \"6e322e371fabf3d1b185b01ce050be042e65f413459854cd5b6c34cf0729acbf\"\n  },\n  \"tests/test_linux_clock_mult_shift_v1.py\": {\n    \"bytes\": 21380,\n    \"git_blob\": \"41e54537abf33462ce8ab936066d679c7df16274\",\n    \"mode\": 420,\n    \"sha256\": \"743be169f56b102a966e1af88c5b2729b0d8db406342c597727c3a532128b2df\"\n  },\n  \"tools/author_linux_clock_mult_shift_v1.py\": {\n    \"bytes\": 30736,\n    \"git_blob\": \"03ded138df7b9e9994a3d89b1d5ee49d969ab681\",\n    \"mode\": 420,\n    \"sha256\": \"0644d06ef2f344a66070607b7efd8392db83a1806c9baad0ae73aae8cacc534f\"\n  },\n  \"compatibility/native-linux-clocksource-limits-v1-abi.json\": {\n    \"bytes\": 3702,\n    \"git_blob\": \"8277cfcfef4b4a3c829904240ae68ad3cf244580\",\n    \"mode\": 420,\n    \"sha256\": \"b283d517c5f1b64b8e4faa897d50cb66b9e9a0c36f20dd5e73bfcfcd0be1646f\"\n  },\n  \"compatibility/native-linux-clocksource-limits-v1-linux-source-lock.json\": {\n    \"bytes\": 9995,\n    \"git_blob\": \"716e8fb2cfdd1dbbb079a09f97e78566234c1338\",\n    \"mode\": 420,\n    \"sha256\": \"0e638f0ec7e2e908aefb39253941c6892da3a11b20ebce9e05f76278194e3b1c\"\n  },\n  \"docs/native-linux-clocksource-limits-v1-draft.md\": {\n    \"bytes\": 2405,\n    \"git_blob\": \"821840fc7d312284715f7a2a837af2601375172b\",\n    \"mode\": 420,\n    \"sha256\": \"61dd1b69719c54b2a9d247c48ad46ac79b2510b2347468a1f1b024d0e6fcc342\"\n  },\n  \"docs/native-linux-clocksource-limits-v1-review.md\": {\n    \"bytes\": 2570,\n    \"git_blob\": \"77673c7e85403f0f0c59b128f117944675739b95\",\n    \"mode\": 420,\n    \"sha256\": \"f572deeb05fddc5d5a7094d1fa61332e9e018a3f3c0856d8e6d72629486ce588\"\n  },\n  \"docs/native-linux-clocksource-limits-v1.md\": {\n    \"bytes\": 7265,\n    \"git_blob\": \"1775db00a6cbb93fab2cba3ed141600716cf3e87\",\n    \"mode\": 420,\n    \"sha256\": \"6611c64096bea863e6a40c2ef7d01e1fd31850e37d30e7038eaea123930653fe\"\n  },\n  \"src/linux_clocksource_limits_v1.hepta\": {\n    \"bytes\": 9449,\n    \"git_blob\": \"ae58e8cb1be90044fba17f7ab44b910e8e2701b5\",\n    \"mode\": 420,\n    \"sha256\": \"bf02be46a6e217cbae3748d4bbd839aa98e6e7d8c927ac071e17bbc3fb9a4a0f\"\n  },\n  \"tests/fixtures/linux_clocksource_limits_v1/candidate_author.py.txt\": {\n    \"bytes\": 14196,\n    \"git_blob\": \"4a94dd7054a2fb6e7af21501eb31a174ff84ea8b\",\n    \"mode\": 420,\n    \"sha256\": \"2011ef026a5ae4f11319a4fc49f8ca6c7cad1e7f974a97a31a5e06bc4b55e701\"\n  },\n  \"tests/fixtures/linux_clocksource_limits_v1/linux_clock_mult_shift_v1_text.py.txt\": {\n    \"bytes\": 17917,\n    \"git_blob\": \"0c05b820fd9f5b4a9aed8d81be569991b8fc2c77\",\n    \"mode\": 420,\n    \"sha256\": \"f6e079e3c41110d25709fd6d1d42535827789bae8ff12d62aa7d8a258fec507b\"\n  },\n  \"tests/fixtures/linux_clocksource_limits_v1/linux_ktime_units_v1.hepta.txt\": {\n    \"bytes\": 5278,\n    \"git_blob\": \"6596b3f8b21e83a563569c7aa0aee4a995cccbdd\",\n    \"mode\": 420,\n    \"sha256\": \"79a65870741481189201a10d1cf5eac1d43d267ff88f1868353e16831648f36d\"\n  },\n  \"tests/fixtures/linux_clocksource_limits_v1/literal_goldens.py.txt\": {\n    \"bytes\": 1392,\n    \"git_blob\": \"3453b68afa0652f046293a9aeb1115b0c2e00984\",\n    \"mode\": 420,\n    \"sha256\": \"a719ec9f43014b6ed383b9fa946ecb3bf27dc361565966dc44a53281d9dd3c42\"\n  },\n  \"tests/linux_clocksource_limits_v1_cases.py\": {\n    \"bytes\": 2602,\n    \"git_blob\": \"e7ed52db68a0142d25b636f097f249b0cdc46ee8\",\n    \"mode\": 420,\n    \"sha256\": \"565b1bc42228526fba7995a5cd6fb0f53b92ac453759fc4bb428b63a9082d448\"\n  },\n  \"tests/linux_clocksource_limits_v1_reference.py\": {\n    \"bytes\": 1457,\n    \"git_blob\": \"bfabfdb9ba3060fb8710adf17125cb7ff2f07adb\",\n    \"mode\": 420,\n    \"sha256\": \"e5d8cfa4699f5dc315aac5d9523c5ba8030056441eef145171d9f754db371b9e\"\n  },\n  \"tests/linux_clocksource_limits_v1_text.py\": {\n    \"bytes\": 18178,\n    \"git_blob\": \"9d828bd016cec2769b639bcc35c44853a702015f\",\n    \"mode\": 420,\n    \"sha256\": \"773d5b5da352eb9b2f4babfdb58d69937e97d686fd739694a2b395d84fd24519\"\n  },\n  \"tests/linux_reference/clocksource_limits_locked/arch/x86/include/asm/div64.h\": {\n    \"bytes\": 3113,\n    \"git_blob\": \"8a2d343f977ec788f29104b1fa76c7f3b7576e47\",\n    \"mode\": 420,\n    \"sha256\": \"db53b75a92cb42107f5e7e98fabd6bff05a04720ad110755facaad5eac34a7fb\"\n  },\n  \"tests/linux_reference/clocksource_limits_locked/arch/x86/include/uapi/asm/bitsperlong.h\": {\n    \"bytes\": 321,\n    \"git_blob\": \"5d72c84588388793d0d54a21b8252c48af3347d6\",\n    \"mode\": 420,\n    \"sha256\": \"8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43\"\n  },\n  \"tests/linux_reference/clocksource_limits_locked/include/asm-generic/bitsperlong.h\": {\n    \"bytes\": 1466,\n    \"git_blob\": \"90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0\",\n    \"mode\": 420,\n    \"sha256\": \"58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b\"\n  },\n  \"tests/linux_reference/clocksource_limits_locked/include/asm-generic/div64.h\": {\n    \"bytes\": 6173,\n    \"git_blob\": \"25e7b4b58dcf55a395b9db72e01f2cd220da58a0\",\n    \"mode\": 420,\n    \"sha256\": \"288acb881f07893b78dde25bd9df2185db53442a38dc42de4ece20e34a7ccdb9\"\n  },\n  \"tests/linux_reference/clocksource_limits_locked/include/asm-generic/int-ll64.h\": {\n    \"bytes\": 863,\n    \"git_blob\": \"a248545f1e18ca3919a3971fa2df23ec09194807\",\n    \"mode\": 420,\n    \"sha256\": \"6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a\"\n  },\n  \"tests/linux_reference/clocksource_limits_locked/include/linux/clocksource.h\": {\n    \"bytes\": 11900,\n    \"git_blob\": \"283d7297aa79bf48aafa4c21b3b178f491963c56\",\n    \"mode\": 420,\n    \"sha256\": \"1ee6bfd650f9a7daa0fd566336860a525338046eb9ffa46ebc5762dbf8ce4d97\"\n  },\n  \"tests/linux_reference/clocksource_limits_locked/include/linux/types.h\": {\n    \"bytes\": 7039,\n    \"git_blob\": \"53e0adca4b9fb516e5b7bbcaadeced855fa567b2\",\n    \"mode\": 420,\n    \"sha256\": \"d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6\"\n  },\n  \"tests/linux_reference/clocksource_limits_locked/include/uapi/asm-generic/bitsperlong.h\": {\n    \"bytes\": 1107,\n    \"git_blob\": \"fadb3f857f2855db40dca88333d977e6a51b4c11\",\n    \"mode\": 420,\n    \"sha256\": \"fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6\"\n  },\n  \"tests/linux_reference/clocksource_limits_locked/include/uapi/asm-generic/int-ll64.h\": {\n    \"bytes\": 879,\n    \"git_blob\": \"1ed06964257c384b9a8cb0df90a650d043f8f232\",\n    \"mode\": 420,\n    \"sha256\": \"faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc\"\n  },\n  \"tests/linux_reference/clocksource_limits_locked/include/uapi/linux/types.h\": {\n    \"bytes\": 2035,\n    \"git_blob\": \"48b933938877d95d6c2a412ed2d7b2e62ace2797\",\n    \"mode\": 420,\n    \"sha256\": \"f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd\"\n  },\n  \"tests/linux_reference/clocksource_limits_locked/kernel/time/clocksource.c\": {\n    \"bytes\": 44001,\n    \"git_blob\": \"58c0ca11cdc5a5923632c9ef10e0a9f7cf798fb5\",\n    \"mode\": 420,\n    \"sha256\": \"b5000d02b088d5e6c72a2059d81499daeed0bb488e26e4cbbd7f8364ed89a217\"\n  },\n  \"tests/test_author_linux_clocksource_limits_v1.py\": {\n    \"bytes\": 11853,\n    \"git_blob\": \"db6f6e21f9e3cd0a4bb038f0c46aef02e6164636\",\n    \"mode\": 420,\n    \"sha256\": \"e9e5d8e951d23d2ee77edc06da4cb1c279a079e757fa7f5cd22349e3237ff4a4\"\n  },\n  \"tests/test_linux_clocksource_limits_v1.py\": {\n    \"bytes\": 27823,\n    \"git_blob\": \"99a5b86d72662efad47cf5ce5a1962cf1a503549\",\n    \"mode\": 420,\n    \"sha256\": \"6b0eae8cb44d0f18d8983876443189dcbe5567978220c36233f7049202ac0405\"\n  },\n  \"tools/author_linux_clocksource_limits_v1.py\": {\n    \"bytes\": 45109,\n    \"git_blob\": \"83408a1828d1fa39d19d5a8d2ee31a4655bac09f\",\n    \"mode\": 420,\n    \"sha256\": \"b4f62994e3cf67d12c308e676e6f6abcb0d6e83928a743cb0b62db6f0d7e3a35\"\n  },\n  \"compatibility/native-linux-clockevent-delta2ns-v1-abi.json\": {\n    \"bytes\": 4074,\n    \"git_blob\": \"a3c01cde4d6de3da2b1a5e4f15e5c0fabbd0194b\",\n    \"mode\": 420,\n    \"sha256\": \"c1cbbc88a1cb873c13afb4c5ff30ed994201491d10821830a033cbd9c224e77c\"\n  },\n  \"compatibility/native-linux-clockevent-delta2ns-v1-linux-source-lock.json\": {\n    \"bytes\": 7347,\n    \"git_blob\": \"aa50740eb7bd3bb43a7a22be0969d2c9b01b1aef\",\n    \"mode\": 420,\n    \"sha256\": \"abb9b2838cafc30bb4b29300a95e9e79db0c24ee24395a928b49f17082754712\"\n  },\n  \"src/linux_clockevent_delta2ns_v1.hepta\": {\n    \"bytes\": 10812,\n    \"git_blob\": \"06684abcdbb3ef63b0735bd1695d6684c3b01f22\",\n    \"mode\": 420,\n    \"sha256\": \"ed0866420f25837074a266632ca1f62e283fd00374cebdab5fb5de510afaa56a\"\n  },\n  \"tests/fixtures/linux_clockevent_delta2ns_v1/clock_mult_shift_text.parent.py.txt\": {\n    \"bytes\": 17917,\n    \"git_blob\": \"0c05b820fd9f5b4a9aed8d81be569991b8fc2c77\",\n    \"mode\": 420,\n    \"sha256\": \"f6e079e3c41110d25709fd6d1d42535827789bae8ff12d62aa7d8a258fec507b\"\n  },\n  \"tests/fixtures/linux_clockevent_delta2ns_v1/literal_goldens.py.txt\": {\n    \"bytes\": 1304,\n    \"git_blob\": \"acb9b11f9d07454be793e2fa438356afc9939f14\",\n    \"mode\": 420,\n    \"sha256\": \"0cb1775494b93712e08e9a999fe9b60e68656fe8b340a991ee4d3916a110c59d\"\n  },\n  \"tests/linux_clockevent_delta2ns_v1_cases.py\": {\n    \"bytes\": 3137,\n    \"git_blob\": \"67d3d51ee5e54bf96b8bb1f59125afd1f0d24a20\",\n    \"mode\": 420,\n    \"sha256\": \"68a3802482ff8be301cd7a8d502d7885b3b64676de98884dd5f2e97156ea7de1\"\n  },\n  \"tests/linux_clockevent_delta2ns_v1_reference.py\": {\n    \"bytes\": 1235,\n    \"git_blob\": \"c314eac154549043ee99ef0d2e8fd12d8a5a1a58\",\n    \"mode\": 420,\n    \"sha256\": \"ae41d8a7b0dd37f5dd3e38a100b0abe601a9e3c4cceefc6bc4a9bc66560f26f2\"\n  },\n  \"tests/linux_clockevent_delta2ns_v1_text.py\": {\n    \"bytes\": 18103,\n    \"git_blob\": \"559c4bb60878e55dd732a9ba01b40d36cddffb41\",\n    \"mode\": 420,\n    \"sha256\": \"ca097552c6122cfc85497d191b897744c738218ca92a4b4aa9ae82357eb65bc9\"\n  },\n  \"tests/linux_reference/clockevent_delta2ns_locked/include/linux/clockchips.h\": {\n    \"bytes\": 7833,\n    \"git_blob\": \"6adb72761246d544e73126d3ec4d86fa8650330d\",\n    \"mode\": 420,\n    \"sha256\": \"8416526efa072787513d039d7d5a2cdd234ccdf9c1b6924609c84318a0c569e5\"\n  },\n  \"tests/linux_reference/clockevent_delta2ns_locked/kernel/time/clockevents.c\": {\n    \"bytes\": 21367,\n    \"git_blob\": \"62ad7c000386ec0137fe7457714c938904d6f0d3\",\n    \"mode\": 420,\n    \"sha256\": \"a765e910ff8e0d3d1978b4393d58ad455982dda03b3b8a367d160c065647ece4\"\n  },\n  \"tests/test_linux_clockevent_delta2ns_v1.py\": {\n    \"bytes\": 34032,\n    \"git_blob\": \"a8d60c6b3912562c12f8ae8c177e730d3ab36e75\",\n    \"mode\": 420,\n    \"sha256\": \"f7a649a31c5eddd3b89240dfdbca555d3ba6696b8d5224b0ee60dc748c8ba1e2\"\n  },\n  \"tools/author_linux_clockevent_delta2ns_v1.py\": {\n    \"bytes\": 28128,\n    \"git_blob\": \"8b2dd77addb6d3212714aeb517d48d0d0a113a92\",\n    \"mode\": 420,\n    \"sha256\": \"938cf0863a2c94db2529c33ae44bc087ba739d937885284b4ca133068ff9e295\"\n  },\n  \"compatibility/native-linux-nsecs-to-jiffies-hz-v1-abi.json\": {\n    \"bytes\": 3638,\n    \"git_blob\": \"97445ffa0cc19974438b6713795dd7f70a1c2c69\",\n    \"mode\": 420,\n    \"sha256\": \"3d9948daca12cb9c3c195c4394b61f6702dde62a70c56168d40238945e9b9af3\"\n  },\n  \"compatibility/native-linux-nsecs-to-jiffies-hz-v1-linux-source-lock.json\": {\n    \"bytes\": 9710,\n    \"git_blob\": \"caed389a0199ecbda105e87eaab948774ef7e1cb\",\n    \"mode\": 420,\n    \"sha256\": \"66621829e254f14bdefc910c324dafda2f013e59590e0dfb5ffb08f3777d6bb7\"\n  },\n  \"src/linux_nsecs_to_jiffies_hz_v1.hepta\": {\n    \"bytes\": 7695,\n    \"git_blob\": \"175bb2f1694e7dce36b582fe8af4c7af4624592a\",\n    \"mode\": 420,\n    \"sha256\": \"1fe3eb582a0ab99f56568d0a1141a1bc0d8dc02d6e560fcd7b59830620c3af0b\"\n  },\n  \"tests/fixtures/linux_nsecs_to_jiffies_hz_v1/clockevent_text.parent.py.txt\": {\n    \"bytes\": 18103,\n    \"git_blob\": \"559c4bb60878e55dd732a9ba01b40d36cddffb41\",\n    \"mode\": 420,\n    \"sha256\": \"ca097552c6122cfc85497d191b897744c738218ca92a4b4aa9ae82357eb65bc9\"\n  },\n  \"tests/fixtures/linux_nsecs_to_jiffies_hz_v1/linux_clock_mult_shift_v1.hepta.txt\": {\n    \"bytes\": 7477,\n    \"git_blob\": \"7e7b7566ef3f00537c5babc121589009bb2ca459\",\n    \"mode\": 420,\n    \"sha256\": \"89c205de952eff96722cbe0d596080c013a66def2e87b147e42d673a3eb690b8\"\n  },\n  \"tests/fixtures/linux_nsecs_to_jiffies_hz_v1/literal_goldens.py.txt\": {\n    \"bytes\": 1822,\n    \"git_blob\": \"97af500858a0c904d1e729e6c60d93856db091a9\",\n    \"mode\": 420,\n    \"sha256\": \"79574c0f5bf5512cfdaec958a06955c3de32ed9b1e390305d28e8a9809939be5\"\n  },\n  \"tests/linux_nsecs_to_jiffies_hz_v1_cases.py\": {\n    \"bytes\": 2726,\n    \"git_blob\": \"3af1902f145df4965b485aea0be20788a74552a9\",\n    \"mode\": 420,\n    \"sha256\": \"832fb5e8c72376f7d111d4accf62d4b0c290b831be080f4e5abdf3d04bd88d6e\"\n  },\n  \"tests/linux_nsecs_to_jiffies_hz_v1_reference.py\": {\n    \"bytes\": 1264,\n    \"git_blob\": \"33565b29c73b0db09eeacf4c52de13472feea0a7\",\n    \"mode\": 420,\n    \"sha256\": \"f8bec8f8307e4b493b72d0d8e075677aee1f5097c3199e24286d2b8df57a7b32\"\n  },\n  \"tests/linux_nsecs_to_jiffies_hz_v1_text.py\": {\n    \"bytes\": 18136,\n    \"git_blob\": \"feaafa1aa086ab9d6e1b30bd8d23f2ac5491bf88\",\n    \"mode\": 420,\n    \"sha256\": \"b9cee71b74c326a4dd3e44921e0fec55bcb12bd8b8281ecde86e23c8b855cc6a\"\n  },\n  \"tests/linux_reference/jiffies64_locked/include/linux/jiffies.h\": {\n    \"bytes\": 21834,\n    \"git_blob\": \"bbd57061802cd090ee65a1458cda4dbf82058c90\",\n    \"mode\": 420,\n    \"sha256\": \"71daf643d8911ef1e9eddd08deef497055a75699905336c59d59c77e2f27a650\"\n  },\n  \"tests/linux_reference/nsecs_jiffies_locked/include/linux/math.h\": {\n    \"bytes\": 6091,\n    \"git_blob\": \"1e8fb3efbc8ce9099e11f43db6ff3088f1570e46\",\n    \"mode\": 420,\n    \"sha256\": \"e0437f2850ef21b25d7f574830d2213cfc97441883624577d7bf1fd7e61adcf1\"\n  },\n  \"tests/linux_reference/nsecs_jiffies_locked/include/linux/math64.h\": {\n    \"bytes\": 11555,\n    \"git_blob\": \"99189410d4bb73dd8ecaf63f998b87ca47d31506\",\n    \"mode\": 420,\n    \"sha256\": \"818050b99681457e791033837830400271ac98e4b88b6fc119c60c17843ae4f4\"\n  },\n  \"tests/linux_reference/nsecs_jiffies_locked/include/vdso/math64.h\": {\n    \"bytes\": 1325,\n    \"git_blob\": \"22ae212f8b28fe0323d3e5b707c09d516a282b83\",\n    \"mode\": 420,\n    \"sha256\": \"3fb06f1564244c3ab205abe547072fb4204ad6252a59cc4c2dfd8050fd9bdb75\"\n  },\n  \"tests/linux_reference/time64_locked/kernel/time/time.c\": {\n    \"bytes\": 27895,\n    \"git_blob\": \"079ab34f61db66f9c71eb1ac59c7ee54f40d2839\",\n    \"mode\": 420,\n    \"sha256\": \"ebeaf97b1314be4bcc8c9f8e1f6755e5992317e74139d5f7c14d94313ea41b3e\"\n  },\n  \"tests/test_linux_nsecs_to_jiffies_hz_v1.py\": {\n    \"bytes\": 34734,\n    \"git_blob\": \"455de34980244921a3e68ebef08b9636b158da6d\",\n    \"mode\": 420,\n    \"sha256\": \"efc8f110fa4ab31742afaf65a180b5f91df874cd769e452773cc8e6debdc2e99\"\n  },\n  \"tools/author_linux_nsecs_to_jiffies_hz_v1.py\": {\n    \"bytes\": 31155,\n    \"git_blob\": \"4a570dacffd7133d79088c67d86a95c8f508c3fd\",\n    \"mode\": 420,\n    \"sha256\": \"d85e591f204c911b71854785d104dc695b482f70930997b4aa05fab9e12fcfc4\"\n  }\n}",
    "count": 1,
    "position": 21288
  },
  {
    "label": "lossless existing source-list collector",
    "old": "def run_controls(root, output, driver_before, component):",
    "new": "def nsecs_jiffies_evidence(namespaces, config, text_module):\n    \"\"\"Retain original source observations without rerunning a model or HIA.\"\"\"\n    model = namespaces.get(config[\"tests\"][-1][0], {})\n    vectors = model.get(\"CORPUS_OBSERVATIONS\", [])\n    evidence = {\n        \"goldens\": model.get(\"GOLDEN_OBSERVATIONS\", []),\n        \"mutants\": model.get(\"MUTANT_OBSERVATIONS\", []),\n        \"divider\": model.get(\"DIVIDER_OBSERVATIONS\", []),\n        \"properties\": model.get(\"PROPERTY_OBSERVATIONS\", []),\n        \"parser\": model.get(\"PARSER_OBSERVATIONS\", []),\n        \"scope\": \"Original supplied-HZ source/model observations; no replay or new oracle\",\n    }\n    counters = {} if text_module is None else dict(text_module.COUNTERS)\n    return vectors, evidence, counters\n\n\ndef run_controls(root, output, driver_before, component):",
    "count": 1,
    "position": 67162
  },
  {
    "label": "route only nsecs source evidence kind",
    "old": "        elif config[\"evidence_kind\"] == \"limits_globals\":\n",
    "new": "        elif config[\"evidence_kind\"] == \"nsecs_jiffies_globals\":\n            vectors, evidence, interpreter_counters = nsecs_jiffies_evidence(\n                namespaces, config, sys.modules.get(config[\"text_module\"]))\n        elif config[\"evidence_kind\"] == \"limits_globals\":\n",
    "count": 1,
    "position": 76359
  }
]""")
NSECS_MAKE_GIT = "1575be9e0a2d1ca170657e91e8566aecc46f97d8"
NSECS_PARENT_MAKE_GIT = "f10b63615d7418faa1198f2c3214b9683964d90a"
NSECS_MAKE_EDITS = json.loads(r"""[
  {
    "label": "add only nsecs source phony target",
    "old": ".PHONY: test-linux-time64-ktime_order-source test-linux-time64-ktime_set-source test-linux-time64-ktime_add_safe-source test-linux-time64-ktime_delta-source test-linux-time64-clocksource_delta-source test-linux-time64-clocksource_cyc2ns-source test-linux-time64-clock_mult_shift-source test-linux-time64-clocksource_limits-source test-linux-time64-clockevent_delta2ns-source\n",
    "new": ".PHONY: test-linux-time64-ktime_order-source test-linux-time64-ktime_set-source test-linux-time64-ktime_add_safe-source test-linux-time64-ktime_delta-source test-linux-time64-clocksource_delta-source test-linux-time64-clocksource_cyc2ns-source test-linux-time64-clock_mult_shift-source test-linux-time64-clocksource_limits-source test-linux-time64-clockevent_delta2ns-source test-linux-time64-nsecs_to_jiffies_hz-source\n",
    "count": 1,
    "position": 8648
  },
  {
    "label": "use unchanged bounded source macro",
    "old": "build-linux-time64-native:\n",
    "new": "test-linux-time64-nsecs_to_jiffies_hz-source:\n\t$(call time64_alias_logged,nsecs-to-jiffies-hz-source,tools/run_linux_ktime_leaf_checks.py --component nsecs_to_jiffies_hz --output \"$(TIME64_NATIVE_WORK)/nsecs-to-jiffies-hz-source\")\n\nbuild-linux-time64-native:\n",
    "count": 1,
    "position": 11005
  }
]""")
NSECS_WORKFLOW_GIT = "204ada9b6fc44a1e996c2278c70b475b9e1b96a0"
NSECS_PARENT_WORKFLOW_GIT = "91a1e900a555fbdc172eade441e94cc1006b04d7"
NSECS_WORKFLOW_EDITS = json.loads(r"""[
  {
    "label": "symmetric eight nsecs source data trigger paths",
    "old": "      - 'tests/linux_reference/clockevent_delta2ns_locked/**'\n",
    "new": "      - 'tests/linux_reference/clockevent_delta2ns_locked/**'\n      - 'src/linux_nsecs_to_jiffies_hz*'\n      - 'compatibility/*nsecs-to-jiffies-hz*'\n      - 'docs/*nsecs-to-jiffies-hz*'\n      - 'tests/*nsecs_to_jiffies_hz*'\n      - 'tools/*nsecs_to_jiffies_hz*'\n      - 'tests/linux_reference/nsecs_jiffies_locked/**'\n      - 'tests/fixtures/linux_nsecs_to_jiffies_hz_v1/**'\n      - 'tests/fixtures/linux_nsecs_to_jiffies_hz_native_integration/**'\n",
    "count": 2,
    "position": 2211
  },
  {
    "label": "one additional automatic component",
    "old": ", clockevent_delta2ns]",
    "new": ", clockevent_delta2ns, nsecs_to_jiffies_hz]",
    "count": 1,
    "position": 11569
  }
]""")
NSECS_SOURCE_PINS = json.loads(r"""{
  "compatibility/hia-link-disjoint-toolchain-lock.json": {
    "bytes": 4436,
    "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f",
    "mode": 420,
    "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04"
  },
  "compatibility/native-linux-nsecs-to-jiffies-hz-v1-abi.json": {
    "bytes": 3638,
    "git_blob": "97445ffa0cc19974438b6713795dd7f70a1c2c69",
    "mode": 420,
    "sha256": "3d9948daca12cb9c3c195c4394b61f6702dde62a70c56168d40238945e9b9af3"
  },
  "compatibility/native-linux-nsecs-to-jiffies-hz-v1-linux-source-lock.json": {
    "bytes": 9710,
    "git_blob": "caed389a0199ecbda105e87eaab948774ef7e1cb",
    "mode": 420,
    "sha256": "66621829e254f14bdefc910c324dafda2f013e59590e0dfb5ffb08f3777d6bb7"
  },
  "src/linux_nsecs_to_jiffies_hz_v1.hepta": {
    "bytes": 7695,
    "git_blob": "175bb2f1694e7dce36b582fe8af4c7af4624592a",
    "mode": 420,
    "sha256": "1fe3eb582a0ab99f56568d0a1141a1bc0d8dc02d6e560fcd7b59830620c3af0b"
  },
  "tests/fixtures/linux_nsecs_to_jiffies_hz_v1/clockevent_text.parent.py.txt": {
    "bytes": 18103,
    "git_blob": "559c4bb60878e55dd732a9ba01b40d36cddffb41",
    "mode": 420,
    "sha256": "ca097552c6122cfc85497d191b897744c738218ca92a4b4aa9ae82357eb65bc9"
  },
  "tests/fixtures/linux_nsecs_to_jiffies_hz_v1/linux_clock_mult_shift_v1.hepta.txt": {
    "bytes": 7477,
    "git_blob": "7e7b7566ef3f00537c5babc121589009bb2ca459",
    "mode": 420,
    "sha256": "89c205de952eff96722cbe0d596080c013a66def2e87b147e42d673a3eb690b8"
  },
  "tests/fixtures/linux_nsecs_to_jiffies_hz_v1/literal_goldens.py.txt": {
    "bytes": 1822,
    "git_blob": "97af500858a0c904d1e729e6c60d93856db091a9",
    "mode": 420,
    "sha256": "79574c0f5bf5512cfdaec958a06955c3de32ed9b1e390305d28e8a9809939be5"
  },
  "tests/linux_nsecs_to_jiffies_hz_v1_cases.py": {
    "bytes": 2726,
    "git_blob": "3af1902f145df4965b485aea0be20788a74552a9",
    "mode": 420,
    "sha256": "832fb5e8c72376f7d111d4accf62d4b0c290b831be080f4e5abdf3d04bd88d6e"
  },
  "tests/linux_nsecs_to_jiffies_hz_v1_reference.py": {
    "bytes": 1264,
    "git_blob": "33565b29c73b0db09eeacf4c52de13472feea0a7",
    "mode": 420,
    "sha256": "f8bec8f8307e4b493b72d0d8e075677aee1f5097c3199e24286d2b8df57a7b32"
  },
  "tests/linux_nsecs_to_jiffies_hz_v1_text.py": {
    "bytes": 18136,
    "git_blob": "feaafa1aa086ab9d6e1b30bd8d23f2ac5491bf88",
    "mode": 420,
    "sha256": "b9cee71b74c326a4dd3e44921e0fec55bcb12bd8b8281ecde86e23c8b855cc6a"
  },
  "tests/linux_reference/clock_mult_shift_locked/arch/x86/include/asm/div64.h": {
    "bytes": 3113,
    "git_blob": "8a2d343f977ec788f29104b1fa76c7f3b7576e47",
    "mode": 420,
    "sha256": "db53b75a92cb42107f5e7e98fabd6bff05a04720ad110755facaad5eac34a7fb"
  },
  "tests/linux_reference/clock_mult_shift_locked/include/asm-generic/div64.h": {
    "bytes": 6173,
    "git_blob": "25e7b4b58dcf55a395b9db72e01f2cd220da58a0",
    "mode": 420,
    "sha256": "288acb881f07893b78dde25bd9df2185db53442a38dc42de4ece20e34a7ccdb9"
  },
  "tests/linux_reference/jiffies64_locked/include/linux/jiffies.h": {
    "bytes": 21834,
    "git_blob": "bbd57061802cd090ee65a1458cda4dbf82058c90",
    "mode": 420,
    "sha256": "71daf643d8911ef1e9eddd08deef497055a75699905336c59d59c77e2f27a650"
  },
  "tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h": {
    "bytes": 321,
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "mode": 420,
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43"
  },
  "tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h": {
    "bytes": 1466,
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0",
    "mode": 420,
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b"
  },
  "tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h": {
    "bytes": 863,
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
    "mode": 420,
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a"
  },
  "tests/linux_reference/ktime_units_locked/include/linux/types.h": {
    "bytes": 7039,
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420,
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6"
  },
  "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h": {
    "bytes": 1107,
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
    "mode": 420,
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6"
  },
  "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h": {
    "bytes": 879,
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420,
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc"
  },
  "tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h": {
    "bytes": 2035,
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420,
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd"
  },
  "tests/linux_reference/ktime_units_locked/include/vdso/time64.h": {
    "bytes": 426,
    "git_blob": "b40cfa2aa33c8dea1aa431cdf7af97ab45b7f9fb",
    "mode": 420,
    "sha256": "7bea2fb74771207f25d0d7659867388c65b74479e0aa7903c4ad0c7e8fac5834"
  },
  "tests/linux_reference/nsecs_jiffies_locked/include/linux/math.h": {
    "bytes": 6091,
    "git_blob": "1e8fb3efbc8ce9099e11f43db6ff3088f1570e46",
    "mode": 420,
    "sha256": "e0437f2850ef21b25d7f574830d2213cfc97441883624577d7bf1fd7e61adcf1"
  },
  "tests/linux_reference/nsecs_jiffies_locked/include/linux/math64.h": {
    "bytes": 11555,
    "git_blob": "99189410d4bb73dd8ecaf63f998b87ca47d31506",
    "mode": 420,
    "sha256": "818050b99681457e791033837830400271ac98e4b88b6fc119c60c17843ae4f4"
  },
  "tests/linux_reference/nsecs_jiffies_locked/include/vdso/math64.h": {
    "bytes": 1325,
    "git_blob": "22ae212f8b28fe0323d3e5b707c09d516a282b83",
    "mode": 420,
    "sha256": "3fb06f1564244c3ab205abe547072fb4204ad6252a59cc4c2dfd8050fd9bdb75"
  },
  "tests/linux_reference/time64_locked/kernel/time/time.c": {
    "bytes": 27895,
    "git_blob": "079ab34f61db66f9c71eb1ac59c7ee54f40d2839",
    "mode": 420,
    "sha256": "ebeaf97b1314be4bcc8c9f8e1f6755e5992317e74139d5f7c14d94313ea41b3e"
  },
  "tests/test_linux_nsecs_to_jiffies_hz_v1.py": {
    "bytes": 34734,
    "git_blob": "455de34980244921a3e68ebef08b9636b158da6d",
    "mode": 420,
    "sha256": "efc8f110fa4ab31742afaf65a180b5f91df874cd769e452773cc8e6debdc2e99"
  },
  "tools/author_linux_nsecs_to_jiffies_hz_v1.py": {
    "bytes": 31155,
    "git_blob": "4a570dacffd7133d79088c67d86a95c8f508c3fd",
    "mode": 420,
    "sha256": "d85e591f204c911b71854785d104dc695b482f70930997b4aa05fab9e12fcfc4"
  },
  "docs/native-linux-nsecs-to-jiffies-hz-v1-draft.md": {
    "bytes": 3627,
    "sha256": "7bcb55e981d511996304e605fc5b97b08dae7ba33b6ebeba36b85aba5943d5e4",
    "git_blob": "05702e20a0a7a1a2b58490cdd940596f750fa358",
    "mode": 420
  }
}""")
NSECS_ENTRY_PINS = json.loads(r"""{
  "compatibility/hia-link-disjoint-toolchain-lock.json": {
    "bytes": 4436,
    "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f",
    "mode": 420,
    "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04"
  },
  "compatibility/native-linux-nsecs-to-jiffies-hz-v1-abi.json": {
    "bytes": 3638,
    "git_blob": "97445ffa0cc19974438b6713795dd7f70a1c2c69",
    "mode": 420,
    "sha256": "3d9948daca12cb9c3c195c4394b61f6702dde62a70c56168d40238945e9b9af3"
  },
  "compatibility/native-linux-nsecs-to-jiffies-hz-v1-linux-source-lock.json": {
    "bytes": 9710,
    "git_blob": "caed389a0199ecbda105e87eaab948774ef7e1cb",
    "mode": 420,
    "sha256": "66621829e254f14bdefc910c324dafda2f013e59590e0dfb5ffb08f3777d6bb7"
  },
  "src/linux_nsecs_to_jiffies_hz_v1.hepta": {
    "bytes": 7695,
    "git_blob": "175bb2f1694e7dce36b582fe8af4c7af4624592a",
    "mode": 420,
    "sha256": "1fe3eb582a0ab99f56568d0a1141a1bc0d8dc02d6e560fcd7b59830620c3af0b"
  },
  "tests/fixtures/linux_nsecs_to_jiffies_hz_v1/clockevent_text.parent.py.txt": {
    "bytes": 18103,
    "git_blob": "559c4bb60878e55dd732a9ba01b40d36cddffb41",
    "mode": 420,
    "sha256": "ca097552c6122cfc85497d191b897744c738218ca92a4b4aa9ae82357eb65bc9"
  },
  "tests/fixtures/linux_nsecs_to_jiffies_hz_v1/linux_clock_mult_shift_v1.hepta.txt": {
    "bytes": 7477,
    "git_blob": "7e7b7566ef3f00537c5babc121589009bb2ca459",
    "mode": 420,
    "sha256": "89c205de952eff96722cbe0d596080c013a66def2e87b147e42d673a3eb690b8"
  },
  "tests/fixtures/linux_nsecs_to_jiffies_hz_v1/literal_goldens.py.txt": {
    "bytes": 1822,
    "git_blob": "97af500858a0c904d1e729e6c60d93856db091a9",
    "mode": 420,
    "sha256": "79574c0f5bf5512cfdaec958a06955c3de32ed9b1e390305d28e8a9809939be5"
  },
  "tests/linux_nsecs_to_jiffies_hz_v1_cases.py": {
    "bytes": 2726,
    "git_blob": "3af1902f145df4965b485aea0be20788a74552a9",
    "mode": 420,
    "sha256": "832fb5e8c72376f7d111d4accf62d4b0c290b831be080f4e5abdf3d04bd88d6e"
  },
  "tests/linux_nsecs_to_jiffies_hz_v1_reference.py": {
    "bytes": 1264,
    "git_blob": "33565b29c73b0db09eeacf4c52de13472feea0a7",
    "mode": 420,
    "sha256": "f8bec8f8307e4b493b72d0d8e075677aee1f5097c3199e24286d2b8df57a7b32"
  },
  "tests/linux_nsecs_to_jiffies_hz_v1_text.py": {
    "bytes": 18136,
    "git_blob": "feaafa1aa086ab9d6e1b30bd8d23f2ac5491bf88",
    "mode": 420,
    "sha256": "b9cee71b74c326a4dd3e44921e0fec55bcb12bd8b8281ecde86e23c8b855cc6a"
  },
  "tests/linux_reference/clock_mult_shift_locked/arch/x86/include/asm/div64.h": {
    "bytes": 3113,
    "git_blob": "8a2d343f977ec788f29104b1fa76c7f3b7576e47",
    "mode": 420,
    "sha256": "db53b75a92cb42107f5e7e98fabd6bff05a04720ad110755facaad5eac34a7fb"
  },
  "tests/linux_reference/clock_mult_shift_locked/include/asm-generic/div64.h": {
    "bytes": 6173,
    "git_blob": "25e7b4b58dcf55a395b9db72e01f2cd220da58a0",
    "mode": 420,
    "sha256": "288acb881f07893b78dde25bd9df2185db53442a38dc42de4ece20e34a7ccdb9"
  },
  "tests/linux_reference/jiffies64_locked/include/linux/jiffies.h": {
    "bytes": 21834,
    "git_blob": "bbd57061802cd090ee65a1458cda4dbf82058c90",
    "mode": 420,
    "sha256": "71daf643d8911ef1e9eddd08deef497055a75699905336c59d59c77e2f27a650"
  },
  "tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h": {
    "bytes": 321,
    "git_blob": "5d72c84588388793d0d54a21b8252c48af3347d6",
    "mode": 420,
    "sha256": "8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43"
  },
  "tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h": {
    "bytes": 1466,
    "git_blob": "90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0",
    "mode": 420,
    "sha256": "58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b"
  },
  "tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h": {
    "bytes": 863,
    "git_blob": "a248545f1e18ca3919a3971fa2df23ec09194807",
    "mode": 420,
    "sha256": "6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a"
  },
  "tests/linux_reference/ktime_units_locked/include/linux/types.h": {
    "bytes": 7039,
    "git_blob": "53e0adca4b9fb516e5b7bbcaadeced855fa567b2",
    "mode": 420,
    "sha256": "d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6"
  },
  "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h": {
    "bytes": 1107,
    "git_blob": "fadb3f857f2855db40dca88333d977e6a51b4c11",
    "mode": 420,
    "sha256": "fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6"
  },
  "tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h": {
    "bytes": 879,
    "git_blob": "1ed06964257c384b9a8cb0df90a650d043f8f232",
    "mode": 420,
    "sha256": "faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc"
  },
  "tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h": {
    "bytes": 2035,
    "git_blob": "48b933938877d95d6c2a412ed2d7b2e62ace2797",
    "mode": 420,
    "sha256": "f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd"
  },
  "tests/linux_reference/ktime_units_locked/include/vdso/time64.h": {
    "bytes": 426,
    "git_blob": "b40cfa2aa33c8dea1aa431cdf7af97ab45b7f9fb",
    "mode": 420,
    "sha256": "7bea2fb74771207f25d0d7659867388c65b74479e0aa7903c4ad0c7e8fac5834"
  },
  "tests/linux_reference/nsecs_jiffies_locked/include/linux/math.h": {
    "bytes": 6091,
    "git_blob": "1e8fb3efbc8ce9099e11f43db6ff3088f1570e46",
    "mode": 420,
    "sha256": "e0437f2850ef21b25d7f574830d2213cfc97441883624577d7bf1fd7e61adcf1"
  },
  "tests/linux_reference/nsecs_jiffies_locked/include/linux/math64.h": {
    "bytes": 11555,
    "git_blob": "99189410d4bb73dd8ecaf63f998b87ca47d31506",
    "mode": 420,
    "sha256": "818050b99681457e791033837830400271ac98e4b88b6fc119c60c17843ae4f4"
  },
  "tests/linux_reference/nsecs_jiffies_locked/include/vdso/math64.h": {
    "bytes": 1325,
    "git_blob": "22ae212f8b28fe0323d3e5b707c09d516a282b83",
    "mode": 420,
    "sha256": "3fb06f1564244c3ab205abe547072fb4204ad6252a59cc4c2dfd8050fd9bdb75"
  },
  "tests/linux_reference/time64_locked/kernel/time/time.c": {
    "bytes": 27895,
    "git_blob": "079ab34f61db66f9c71eb1ac59c7ee54f40d2839",
    "mode": 420,
    "sha256": "ebeaf97b1314be4bcc8c9f8e1f6755e5992317e74139d5f7c14d94313ea41b3e"
  },
  "tests/test_linux_nsecs_to_jiffies_hz_v1.py": {
    "bytes": 34734,
    "git_blob": "455de34980244921a3e68ebef08b9636b158da6d",
    "mode": 420,
    "sha256": "efc8f110fa4ab31742afaf65a180b5f91df874cd769e452773cc8e6debdc2e99"
  },
  "tools/author_linux_nsecs_to_jiffies_hz_v1.py": {
    "bytes": 31155,
    "git_blob": "4a570dacffd7133d79088c67d86a95c8f508c3fd",
    "mode": 420,
    "sha256": "d85e591f204c911b71854785d104dc695b482f70930997b4aa05fab9e12fcfc4"
  }
}""")
NSECS_CURRENT_FILES = json.loads(r"""{
  "tests/linux_time64_native.py": {
    "bytes": 52853,
    "sha256": "ab32a4f41a1607384bc49bb60e73b7b92a9602eafa53c2c38f539c56c469e138",
    "git_blob": "264d5a949a17af1871b7e170bdc6bec43ea4ed3f",
    "mode": 420
  },
  "tools/run_linux_ktime_leaf_checks.py": {
    "bytes": 89775,
    "sha256": "b693e7e6a06da3630dcddab2cfa8c50c5438263078959108e6732770c6e0a498",
    "git_blob": "07dfc489e3992ea0a267e1e7053fad1571e5eeec",
    "mode": 420
  },
  "tools/linux_time64_native.mk": {
    "bytes": 13734,
    "sha256": "bf808c4c68cca9e892622004eae98fe4f84c3942e5c0aaa2e9f5d85f6df1e93b",
    "git_blob": "35f18772c2283ff8fdc3bbeadc685c20d66cd659",
    "mode": 420
  },
  ".github/workflows/native-linux-time64-values-v1.yml": {
    "bytes": 15175,
    "sha256": "778961b01e7baf3b2e418da95cba60f66646167846b1b92d1fc3950475a253c9",
    "git_blob": "21d7f50e885fbe9ce042a6f3db03633f5e2561b3",
    "mode": 420
  },
  "docs/native-linux-nsecs-to-jiffies-hz-v1-shared-integration.md": {
    "bytes": 4346,
    "sha256": "0e29fa2efc8ebb02166437bd64e63b36c4a58de4f21115d599d6d47c3c3ea1e2",
    "git_blob": "c6d3641baaa759e17b939af3e363fbe0f018a945",
    "mode": 420
  },
  "tests/linux_nsecs_to_jiffies_hz_native_cases.py": {
    "bytes": 8306,
    "sha256": "7456d1e3e9aa6cdf973882689d45af814b6b4e9be333137d4f168e1190a3c10c",
    "git_blob": "c81c38b02b06603ebdde23c74797a38d2dd795c4",
    "mode": 420
  },
  "tests/test_linux_nsecs_to_jiffies_hz_native_cases.py": {
    "bytes": 35772,
    "sha256": "76dcdea45e6b0abf433a48a15d471859dc123abe0c8fdd1331399510b5ed7256",
    "git_blob": "7a1691dc5811ce6e8f92c5b3292b5bcb8e32ed64",
    "mode": 420
  },
  "docs/native-linux-nsecs-to-jiffies-hz-v1-native-integration.md": {
    "bytes": 4141,
    "sha256": "eb35b6be50e572ff785b39dcffbb142058d3a6076fa31d960ac0621e6e0b4c95",
    "git_blob": "0b1c44165986158951e1e5516c27fc32006695fb",
    "mode": 420
  }
}""")
NSECS_WORKFLOW_PATH_ADDITIONS = json.loads(r"""[
  "src/linux_nsecs_to_jiffies_hz*",
  "compatibility/*nsecs-to-jiffies-hz*",
  "docs/*nsecs-to-jiffies-hz*",
  "tests/*nsecs_to_jiffies_hz*",
  "tools/*nsecs_to_jiffies_hz*",
  "tests/linux_reference/nsecs_jiffies_locked/**",
  "tests/fixtures/linux_nsecs_to_jiffies_hz_v1/**",
  "tests/fixtures/linux_nsecs_to_jiffies_hz_native_integration/**"
]""")
NSECS_PRIOR_METHOD_EDITS = json.loads(r"""[
  {
    "label": "historical complete inverse and original mutation controls bind exact parent",
    "old": "    def test_clockevent_full_inverse_and_all_102_prior_shared_methods(self):\n        parent = (ROOT / CLOCKEVENT_CONTROL_PARENT).read_text()\n        self.assertEqual(static.git_blob(parent.encode()), CLOCKEVENT_CONTROL_PARENT_GIT)\n        current = Path(__file__).read_text()\n        prior, actual = clockevent_prior_methods(parent), clockevent_prior_methods(current)\n        self.assertEqual(set(prior), set(actual))\n        changed = {key for key in prior if prior[key] != actual[key]}\n        self.assertEqual(changed, {\n            (\"LimitsIntegrationControls\", \"test_limits_full_inverse_and_all_ninety_prior_methods\"),\n            (\"LimitsIntegrationControls\", \"test_actual_limits_eighth_launcher_branch_collects_all_original_lists\"),\n            (\"LimitsIntegrationControls\", \"test_actual_limits_make_workflow_inverse_and_all_trigger_paths\")})\n        self.assertEqual(sum(prior[key] == actual[key] for key in prior), 99)\n        self.assertEqual(restore_clockevent_control_text(current), parent)\n        self.assertEqual(static.git_blob(self.ancestor.encode()), LIMITS_NATIVE_GIT)\n        for edits, raw, actual_git, old_git in (\n            (CLOCKEVENT_NATIVE_EDITS, self.current, CLOCKEVENT_NATIVE_GIT, LIMITS_NATIVE_GIT),\n            (CLOCKEVENT_LAUNCHER_EDITS, (ROOT/CYC_LAUNCHER).read_text(),\n             CLOCKEVENT_LAUNCHER_GIT, LIMITS_LAUNCHER_GIT),\n            (CLOCKEVENT_MAKE_EDITS, (ROOT/\"tools/linux_time64_native.mk\").read_text(),\n             CLOCKEVENT_MAKE_GIT, LIMITS_MAKE_GIT),\n            (CLOCKEVENT_WORKFLOW_EDITS, (ROOT/\".github/workflows/native-linux-time64-values-v1.yml\").read_text(),\n             CLOCKEVENT_WORKFLOW_GIT, LIMITS_WORKFLOW_GIT)):\n            for edit in edits:\n                with self.assertRaises(AssertionError):\n                    restore_limits_text(raw.replace(edit[\"new\"],edit[\"new\"]+\" \",1),\n                                        edits,actual_git,old_git)\n        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])\n",
    "new": "    def test_clockevent_full_inverse_and_all_102_prior_shared_methods(self):\n        parent = (ROOT / CLOCKEVENT_CONTROL_PARENT).read_text()\n        self.assertEqual(static.git_blob(parent.encode()), CLOCKEVENT_CONTROL_PARENT_GIT)\n        current = restore_nsecs_control_text(Path(__file__).read_text())\n        prior, actual = clockevent_prior_methods(parent), clockevent_prior_methods(current)\n        self.assertEqual(set(prior), set(actual))\n        changed = {key for key in prior if prior[key] != actual[key]}\n        self.assertEqual(changed, {\n            (\"LimitsIntegrationControls\", \"test_limits_full_inverse_and_all_ninety_prior_methods\"),\n            (\"LimitsIntegrationControls\", \"test_actual_limits_eighth_launcher_branch_collects_all_original_lists\"),\n            (\"LimitsIntegrationControls\", \"test_actual_limits_make_workflow_inverse_and_all_trigger_paths\")})\n        self.assertEqual(sum(prior[key] == actual[key] for key in prior), 99)\n        self.assertEqual(restore_clockevent_control_text(current), parent)\n        self.assertEqual(static.git_blob(self.ancestor.encode()), LIMITS_NATIVE_GIT)\n        for edits, raw, actual_git, old_git in (\n            (CLOCKEVENT_NATIVE_EDITS, self.current, CLOCKEVENT_NATIVE_GIT, LIMITS_NATIVE_GIT),\n            (CLOCKEVENT_LAUNCHER_EDITS, (ROOT/CYC_LAUNCHER).read_text(),\n             CLOCKEVENT_LAUNCHER_GIT, LIMITS_LAUNCHER_GIT),\n            (CLOCKEVENT_MAKE_EDITS, (ROOT/\"tools/linux_time64_native.mk\").read_text(),\n             CLOCKEVENT_MAKE_GIT, LIMITS_MAKE_GIT),\n            (CLOCKEVENT_WORKFLOW_EDITS, (ROOT/\".github/workflows/native-linux-time64-values-v1.yml\").read_text(),\n             CLOCKEVENT_WORKFLOW_GIT, LIMITS_WORKFLOW_GIT)):\n            raw = restore_nsecs_if_current(raw)\n            self.assertEqual(static.git_blob(raw.encode()), actual_git)\n            for edit in edits:\n                with self.assertRaises(AssertionError):\n                    restore_limits_text(raw.replace(edit[\"new\"],edit[\"new\"]+\" \",1),\n                                        edits,actual_git,old_git)\n        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])\n",
    "count": 1
  },
  {
    "label": "historical launcher explicitly restores full parent",
    "old": "    def test_actual_clockevent_ninth_launcher_and_complete_original_list_collection(self):\n        current=(ROOT/CYC_LAUNCHER).read_text()\n        parent=restore_limits_text(current,CLOCKEVENT_LAUNCHER_EDITS,\n                                   CLOCKEVENT_LAUNCHER_GIT,LIMITS_LAUNCHER_GIT)\n        self.assertEqual(parent,(ROOT/CLOCKEVENT_LAUNCHER_PARENT).read_text())\n        old,new=literal_assignment(parent,\"COMPONENTS\"),literal_assignment(current,\"COMPONENTS\")\n        self.assertEqual({name:new[name] for name in old},old)\n        self.assertEqual(set(new)-set(old),{CLOCKEVENT_COMPONENT})\n        config=new[CLOCKEVENT_COMPONENT]\n        self.assertEqual(config,CLOCKEVENT_LAUNCHER_CONFIG)\n        self.assertEqual((len(config[\"input_paths\"]),config[\"expected_tests\"],config[\"expected_vectors\"]),\n                         (23,19,7278))\n        old_pins,new_pins=literal_assignment(parent,\"SOURCE_PIN_TABLE\"),literal_assignment(current,\"SOURCE_PIN_TABLE\")\n        self.assertEqual({name:new_pins[name] for name in old_pins},old_pins)\n        self.assertEqual((len(old_pins),len(new_pins)),(131,143))\n        self.assertEqual(sum(row[\"expected_tests\"] for row in new.values()),165)\n        self.assertEqual(sum(row[\"expected_vectors\"] for row in new.values()),72550)\n        for name in (\"under\",\"identity\",\"emit_json\",\"require_root_output\",\"read_inputs\",\"inventory\",\n                     \"copy_stage\",\"exact_tests\",\"mult_shift_evidence\",\"limits_evidence\",\"main\"):\n            self.assertEqual(complete_block(current,name),complete_block(parent,name))\n        body=complete_block(current,\"run_controls\")\n        for edit in reversed(CLOCKEVENT_LAUNCHER_EDITS):\n            if edit[\"new\"] in body:\n                body=body.replace(edit[\"new\"],edit[\"old\"],1)\n        self.assertEqual(body,complete_block(parent,\"run_controls\"))\n        collector=ast.parse(complete_block(current,\"clockevent_evidence\")).body[0]\n        namespace={}\n        exec(compile(ast.Module(body=[collector],type_ignores=[]),\n                     \"clockevent-original-list-collection.pure-control\",\"exec\"),namespace)\n        wide=[{\"word\":(1<<64)-1,\"full_hex\":\"ffffffffffffffff0100000000000000\"}]\n        keys=(\"CORPUS_OBSERVATIONS\",\"GOLDEN_OBSERVATIONS\",\"MUTANT_OBSERVATIONS\",\n              \"DIVIDER_OBSERVATIONS\",\"PROPERTY_OBSERVATIONS\",\"PARSER_OBSERVATIONS\")\n        model={key:copy.deepcopy(wide) for key in keys}\n        spaces={config[\"tests\"][0][0]:model}\n        class OriginalCounter:\n            COUNTERS={\"calls\":7278,\"instructions\":(1<<64)-1}\n        vectors,evidence,counters=namespace[\"clockevent_evidence\"](spaces,config,OriginalCounter)\n        self.assertIs(vectors,model[\"CORPUS_OBSERVATIONS\"])\n        for field,key in zip((\"goldens\",\"mutants\",\"divider\",\"properties\",\"parser\"),keys[1:]):\n            self.assertIs(evidence[field],model[key])\n        self.assertEqual(counters,OriginalCounter.COUNTERS)\n        self.assertIsNot(counters,OriginalCounter.COUNTERS)\n        self.assertEqual(model,{key:wide for key in keys})\n",
    "new": "    def test_actual_clockevent_ninth_launcher_and_complete_original_list_collection(self):\n        current=restore_nsecs_if_current((ROOT/CYC_LAUNCHER).read_text())\n        parent=restore_limits_text(current,CLOCKEVENT_LAUNCHER_EDITS,\n                                   CLOCKEVENT_LAUNCHER_GIT,LIMITS_LAUNCHER_GIT)\n        self.assertEqual(parent,(ROOT/CLOCKEVENT_LAUNCHER_PARENT).read_text())\n        old,new=literal_assignment(parent,\"COMPONENTS\"),literal_assignment(current,\"COMPONENTS\")\n        self.assertEqual({name:new[name] for name in old},old)\n        self.assertEqual(set(new)-set(old),{CLOCKEVENT_COMPONENT})\n        config=new[CLOCKEVENT_COMPONENT]\n        self.assertEqual(config,CLOCKEVENT_LAUNCHER_CONFIG)\n        self.assertEqual((len(config[\"input_paths\"]),config[\"expected_tests\"],config[\"expected_vectors\"]),\n                         (23,19,7278))\n        old_pins,new_pins=literal_assignment(parent,\"SOURCE_PIN_TABLE\"),literal_assignment(current,\"SOURCE_PIN_TABLE\")\n        self.assertEqual({name:new_pins[name] for name in old_pins},old_pins)\n        self.assertEqual((len(old_pins),len(new_pins)),(131,143))\n        self.assertEqual(sum(row[\"expected_tests\"] for row in new.values()),165)\n        self.assertEqual(sum(row[\"expected_vectors\"] for row in new.values()),72550)\n        for name in (\"under\",\"identity\",\"emit_json\",\"require_root_output\",\"read_inputs\",\"inventory\",\n                     \"copy_stage\",\"exact_tests\",\"mult_shift_evidence\",\"limits_evidence\",\"main\"):\n            self.assertEqual(complete_block(current,name),complete_block(parent,name))\n        body=complete_block(current,\"run_controls\")\n        for edit in reversed(CLOCKEVENT_LAUNCHER_EDITS):\n            if edit[\"new\"] in body:\n                body=body.replace(edit[\"new\"],edit[\"old\"],1)\n        self.assertEqual(body,complete_block(parent,\"run_controls\"))\n        collector=ast.parse(complete_block(current,\"clockevent_evidence\")).body[0]\n        namespace={}\n        exec(compile(ast.Module(body=[collector],type_ignores=[]),\n                     \"clockevent-original-list-collection.pure-control\",\"exec\"),namespace)\n        wide=[{\"word\":(1<<64)-1,\"full_hex\":\"ffffffffffffffff0100000000000000\"}]\n        keys=(\"CORPUS_OBSERVATIONS\",\"GOLDEN_OBSERVATIONS\",\"MUTANT_OBSERVATIONS\",\n              \"DIVIDER_OBSERVATIONS\",\"PROPERTY_OBSERVATIONS\",\"PARSER_OBSERVATIONS\")\n        model={key:copy.deepcopy(wide) for key in keys}\n        spaces={config[\"tests\"][0][0]:model}\n        class OriginalCounter:\n            COUNTERS={\"calls\":7278,\"instructions\":(1<<64)-1}\n        vectors,evidence,counters=namespace[\"clockevent_evidence\"](spaces,config,OriginalCounter)\n        self.assertIs(vectors,model[\"CORPUS_OBSERVATIONS\"])\n        for field,key in zip((\"goldens\",\"mutants\",\"divider\",\"properties\",\"parser\"),keys[1:]):\n            self.assertIs(evidence[field],model[key])\n        self.assertEqual(counters,OriginalCounter.COUNTERS)\n        self.assertIsNot(counters,OriginalCounter.COUNTERS)\n        self.assertEqual(model,{key:wide for key in keys})\n",
    "count": 1
  },
  {
    "label": "historical Make and workflow explicitly restore complete parents",
    "old": "    def test_actual_clockevent_make_workflow_inverse_and_segment_aware_closure(self):\n        make=(ROOT/\"tools/linux_time64_native.mk\").read_text()\n        workflow=(ROOT/\".github/workflows/native-linux-time64-values-v1.yml\").read_text()\n        old_make=restore_limits_text(make,CLOCKEVENT_MAKE_EDITS,CLOCKEVENT_MAKE_GIT,LIMITS_MAKE_GIT)\n        old_workflow=restore_limits_text(workflow,CLOCKEVENT_WORKFLOW_EDITS,\n                                        CLOCKEVENT_WORKFLOW_GIT,LIMITS_WORKFLOW_GIT)\n        recipe=('test-linux-time64-clockevent_delta2ns-source:\\n'\n                '\\t$(call time64_alias_logged,clockevent-delta2ns-source,tools/run_linux_ktime_leaf_checks.py'\n                ' --component clockevent_delta2ns --output \"$(TIME64_NATIVE_WORK)/clockevent-delta2ns-source\")\\n')\n        self.assertEqual(make.count(recipe),1)\n        self.assertEqual(make[make.index(\"build-linux-time64-native:\\n\"):],\n                         old_make[old_make.index(\"build-linux-time64-native:\\n\"):])\n        self.assertEqual(make[make.index(\"define time64_alias_logged\\n\"):make.index(\"\\nendef\")],\n                         old_make[old_make.index(\"define time64_alias_logged\\n\"):old_make.index(\"\\nendef\")])\n        new_patterns=[]\n        for event in (\"push\",\"pull_request\"):\n            patterns=clock_workflow_patterns(workflow,event)\n            previous=clock_workflow_patterns(old_workflow,event)\n            additions=[name for name in patterns if name not in previous]\n            self.assertEqual(len(additions),9)\n            self.assertEqual([name for name in patterns if name not in additions],previous)\n            new_patterns.append(additions)\n            for relative in {path.relative_to(ROOT).as_posix() for path in clockevent_inputs()}:\n                self.assertTrue(any(github_path_pattern(relative,pattern) for pattern in patterns),\n                                (event,relative))\n        self.assertEqual(*new_patterns)\n        self.assertFalse(github_path_pattern(\"tests/a/b.py\",\"tests/*\"))\n        self.assertTrue(github_path_pattern(\"tests/a/b.py\",\"tests/**\"))\n        self.assertEqual(workflow.count(\", clockevent_delta2ns]\"),1)\n        self.assertEqual(workflow[workflow.index(\"\\npermissions:\\n\"):].replace(\n            \", clockevent_delta2ns]\",\"]\",1),old_workflow[old_workflow.index(\"\\npermissions:\\n\"):])\n        self.assertEqual(ACTUAL_EXECUTION_EVENTS,[])\n",
    "new": "    def test_actual_clockevent_make_workflow_inverse_and_segment_aware_closure(self):\n        make=restore_nsecs_if_current((ROOT/\"tools/linux_time64_native.mk\").read_text())\n        workflow=restore_nsecs_if_current((ROOT/\".github/workflows/native-linux-time64-values-v1.yml\").read_text())\n        old_make=restore_limits_text(make,CLOCKEVENT_MAKE_EDITS,CLOCKEVENT_MAKE_GIT,LIMITS_MAKE_GIT)\n        old_workflow=restore_limits_text(workflow,CLOCKEVENT_WORKFLOW_EDITS,\n                                        CLOCKEVENT_WORKFLOW_GIT,LIMITS_WORKFLOW_GIT)\n        recipe=('test-linux-time64-clockevent_delta2ns-source:\\n'\n                '\\t$(call time64_alias_logged,clockevent-delta2ns-source,tools/run_linux_ktime_leaf_checks.py'\n                ' --component clockevent_delta2ns --output \"$(TIME64_NATIVE_WORK)/clockevent-delta2ns-source\")\\n')\n        self.assertEqual(make.count(recipe),1)\n        self.assertEqual(make[make.index(\"build-linux-time64-native:\\n\"):],\n                         old_make[old_make.index(\"build-linux-time64-native:\\n\"):])\n        self.assertEqual(make[make.index(\"define time64_alias_logged\\n\"):make.index(\"\\nendef\")],\n                         old_make[old_make.index(\"define time64_alias_logged\\n\"):old_make.index(\"\\nendef\")])\n        new_patterns=[]\n        for event in (\"push\",\"pull_request\"):\n            patterns=clock_workflow_patterns(workflow,event)\n            previous=clock_workflow_patterns(old_workflow,event)\n            additions=[name for name in patterns if name not in previous]\n            self.assertEqual(len(additions),9)\n            self.assertEqual([name for name in patterns if name not in additions],previous)\n            new_patterns.append(additions)\n            for relative in {path.relative_to(ROOT).as_posix() for path in clockevent_inputs()}:\n                self.assertTrue(any(github_path_pattern(relative,pattern) for pattern in patterns),\n                                (event,relative))\n        self.assertEqual(*new_patterns)\n        self.assertFalse(github_path_pattern(\"tests/a/b.py\",\"tests/*\"))\n        self.assertTrue(github_path_pattern(\"tests/a/b.py\",\"tests/**\"))\n        self.assertEqual(workflow.count(\", clockevent_delta2ns]\"),1)\n        self.assertEqual(workflow[workflow.index(\"\\npermissions:\\n\"):].replace(\n            \", clockevent_delta2ns]\",\"]\",1),old_workflow[old_workflow.index(\"\\npermissions:\\n\"):])\n        self.assertEqual(ACTUAL_EXECUTION_EVENTS,[])\n",
    "count": 1
  }
]""")
NSECS_OUTSIDE_EDITS = json.loads(r"""[
  {
    "label": "bind actual current bytes and modes in SCALARS_ENTRY_PINS",
    "old": "SCALARS_ENTRY_PINS = {\n  \"tools/run_linux_ktime_scalars_v1_checks.py\": {\n    \"bytes\": 23334,\n    \"sha256\": \"1cf5a3a5ee8e96dca26c2dfc7576c7165957b7222453720bf572ecdb76187781\",\n    \"git_blob\": \"5909e51c018a1f309c1bc9360fe1a348aeb1cf88\",\n    \"mode\": 420\n  },\n  \"tools/linux_time64_native.mk\": {\n    \"bytes\": 13170,\n    \"git_blob\": \"f10b63615d7418faa1198f2c3214b9683964d90a\",\n    \"mode\": 420,\n    \"sha256\": \"99257babc7075387970cff9d861c61350d0562ad8159a7e9ed5bf108b73b5490\"\n  },\n  \".github/workflows/native-linux-time64-values-v1.yml\": {\n    \"bytes\": 13837,\n    \"git_blob\": \"91a1e900a555fbdc172eade441e94cc1006b04d7\",\n    \"mode\": 420,\n    \"sha256\": \"ffa4ee62385ac5f3133fa85c772b6513035315f53d43a3a83d5099062445dc6c\"\n  }\n}",
    "new": "SCALARS_ENTRY_PINS = {\n  \"tools/run_linux_ktime_scalars_v1_checks.py\": {\n    \"bytes\": 23334,\n    \"sha256\": \"1cf5a3a5ee8e96dca26c2dfc7576c7165957b7222453720bf572ecdb76187781\",\n    \"git_blob\": \"5909e51c018a1f309c1bc9360fe1a348aeb1cf88\",\n    \"mode\": 420\n  },\n  \"tools/linux_time64_native.mk\": {\n    \"bytes\": 13447,\n    \"git_blob\": \"1575be9e0a2d1ca170657e91e8566aecc46f97d8\",\n    \"mode\": 420,\n    \"sha256\": \"3266c14f7743b4591042800d90db9bafef401a10125df92ba2ac66c22c46201f\"\n  },\n  \".github/workflows/native-linux-time64-values-v1.yml\": {\n    \"bytes\": 14630,\n    \"git_blob\": \"204ada9b6fc44a1e996c2278c70b475b9e1b96a0\",\n    \"mode\": 420,\n    \"sha256\": \"2a1db9c5d724b4e6b9a397df40b482916da719aa6d1b1de33e7cfeb6aec4d627\"\n  }\n}",
    "count": 1,
    "position": 9402
  },
  {
    "label": "bind actual current bytes and modes in CYC_CURRENT_FILES",
    "old": "CYC_CURRENT_FILES = json.loads(r'''{\n  \"tests/linux_time64_native.py\": {\n    \"bytes\": 52031,\n    \"git_blob\": \"bb3528ef754a086c5851d4cb9f6e7cbbe47b35b9\",\n    \"mode\": 420,\n    \"sha256\": \"d70bce7de5284c060df9a88beea4118833c4484bf15f625ec9cf741bbc7b370e\"\n  },\n  \"tools/run_linux_ktime_leaf_checks.py\": {\n    \"bytes\": 75866,\n    \"git_blob\": \"bcb54c934822b86a8241ae82eaa7c32129733a3a\",\n    \"mode\": 420,\n    \"sha256\": \"2f3c6059816b543076651fb5cc4b1df3e98efa5f2ce56e75fd6c01499dcecd24\"\n  },\n  \"tools/linux_time64_native.mk\": {\n    \"bytes\": 13170,\n    \"git_blob\": \"f10b63615d7418faa1198f2c3214b9683964d90a\",\n    \"mode\": 420,\n    \"sha256\": \"99257babc7075387970cff9d861c61350d0562ad8159a7e9ed5bf108b73b5490\"\n  },\n  \".github/workflows/native-linux-time64-values-v1.yml\": {\n    \"bytes\": 13837,\n    \"git_blob\": \"91a1e900a555fbdc172eade441e94cc1006b04d7\",\n    \"mode\": 420,\n    \"sha256\": \"ffa4ee62385ac5f3133fa85c772b6513035315f53d43a3a83d5099062445dc6c\"\n  }\n}''')",
    "new": "CYC_CURRENT_FILES = json.loads(r'''{\n  \"tests/linux_time64_native.py\": {\n    \"bytes\": 52435,\n    \"git_blob\": \"37f22aa8a2dc3b56d7ab7691b0bf8def1c8d40c9\",\n    \"mode\": 420,\n    \"sha256\": \"9ea45cd65d69205c9e057d5ac19409b3463b85f806a38505062f204b6c9307f9\"\n  },\n  \"tools/run_linux_ktime_leaf_checks.py\": {\n    \"bytes\": 83208,\n    \"git_blob\": \"069906751ead2313303f0f7aa0b102e2b3920b5b\",\n    \"mode\": 420,\n    \"sha256\": \"26d68d8d0235281e18b468068d409bf5b02f76ad0d450c76b7d0389ed334ad4f\"\n  },\n  \"tools/linux_time64_native.mk\": {\n    \"bytes\": 13447,\n    \"git_blob\": \"1575be9e0a2d1ca170657e91e8566aecc46f97d8\",\n    \"mode\": 420,\n    \"sha256\": \"3266c14f7743b4591042800d90db9bafef401a10125df92ba2ac66c22c46201f\"\n  },\n  \".github/workflows/native-linux-time64-values-v1.yml\": {\n    \"bytes\": 14630,\n    \"git_blob\": \"204ada9b6fc44a1e996c2278c70b475b9e1b96a0\",\n    \"mode\": 420,\n    \"sha256\": \"2a1db9c5d724b4e6b9a397df40b482916da719aa6d1b1de33e7cfeb6aec4d627\"\n  }\n}''')",
    "count": 1,
    "position": 268211
  },
  {
    "label": "bind actual current bytes and modes in MULT_CURRENT_FILES",
    "old": "MULT_CURRENT_FILES = json.loads(r'''{\n  \"tests/linux_time64_native.py\": {\n    \"bytes\": 52031,\n    \"git_blob\": \"bb3528ef754a086c5851d4cb9f6e7cbbe47b35b9\",\n    \"mode\": 420,\n    \"sha256\": \"d70bce7de5284c060df9a88beea4118833c4484bf15f625ec9cf741bbc7b370e\"\n  },\n  \"tools/run_linux_ktime_leaf_checks.py\": {\n    \"bytes\": 75866,\n    \"git_blob\": \"bcb54c934822b86a8241ae82eaa7c32129733a3a\",\n    \"mode\": 420,\n    \"sha256\": \"2f3c6059816b543076651fb5cc4b1df3e98efa5f2ce56e75fd6c01499dcecd24\"\n  },\n  \"tools/linux_time64_native.mk\": {\n    \"bytes\": 13170,\n    \"git_blob\": \"f10b63615d7418faa1198f2c3214b9683964d90a\",\n    \"mode\": 420,\n    \"sha256\": \"99257babc7075387970cff9d861c61350d0562ad8159a7e9ed5bf108b73b5490\"\n  },\n  \".github/workflows/native-linux-time64-values-v1.yml\": {\n    \"bytes\": 13837,\n    \"git_blob\": \"91a1e900a555fbdc172eade441e94cc1006b04d7\",\n    \"mode\": 420,\n    \"sha256\": \"ffa4ee62385ac5f3133fa85c772b6513035315f53d43a3a83d5099062445dc6c\"\n  },\n  \"tests/linux_clock_mult_shift_native_cases.py\": {\n    \"bytes\": 6956,\n    \"sha256\": \"3843d52490f0180a1f576a221abcd1f39f24152292fa50f527f9302a9cdfb043\",\n    \"git_blob\": \"e93e3fcb2ca76543e2b88dd9e76d29cf96123da8\",\n    \"mode\": 420\n  },\n  \"tests/test_linux_clock_mult_shift_native_cases.py\": {\n    \"bytes\": 15759,\n    \"sha256\": \"366573c991e0e07298784ba1c46cf6f228b785021b870d58b686ca3da2e3eeef\",\n    \"git_blob\": \"8c89dbb1cdfd10fdb1663d0450840920fb907dcb\",\n    \"mode\": 420\n  },\n  \"docs/native-linux-clock-mult-shift-v1-integration.md\": {\n    \"bytes\": 7035,\n    \"sha256\": \"7437e81957ec831b6721f93ff43c08a0e54e0caba3ff561e145d71f34ae2b288\",\n    \"git_blob\": \"56ae197dad2e9da6ed0775f909535c38ae403714\",\n    \"mode\": 420\n  }\n}''')",
    "new": "MULT_CURRENT_FILES = json.loads(r'''{\n  \"tests/linux_time64_native.py\": {\n    \"bytes\": 52435,\n    \"git_blob\": \"37f22aa8a2dc3b56d7ab7691b0bf8def1c8d40c9\",\n    \"mode\": 420,\n    \"sha256\": \"9ea45cd65d69205c9e057d5ac19409b3463b85f806a38505062f204b6c9307f9\"\n  },\n  \"tools/run_linux_ktime_leaf_checks.py\": {\n    \"bytes\": 83208,\n    \"git_blob\": \"069906751ead2313303f0f7aa0b102e2b3920b5b\",\n    \"mode\": 420,\n    \"sha256\": \"26d68d8d0235281e18b468068d409bf5b02f76ad0d450c76b7d0389ed334ad4f\"\n  },\n  \"tools/linux_time64_native.mk\": {\n    \"bytes\": 13447,\n    \"git_blob\": \"1575be9e0a2d1ca170657e91e8566aecc46f97d8\",\n    \"mode\": 420,\n    \"sha256\": \"3266c14f7743b4591042800d90db9bafef401a10125df92ba2ac66c22c46201f\"\n  },\n  \".github/workflows/native-linux-time64-values-v1.yml\": {\n    \"bytes\": 14630,\n    \"git_blob\": \"204ada9b6fc44a1e996c2278c70b475b9e1b96a0\",\n    \"mode\": 420,\n    \"sha256\": \"2a1db9c5d724b4e6b9a397df40b482916da719aa6d1b1de33e7cfeb6aec4d627\"\n  },\n  \"tests/linux_clock_mult_shift_native_cases.py\": {\n    \"bytes\": 6956,\n    \"sha256\": \"3843d52490f0180a1f576a221abcd1f39f24152292fa50f527f9302a9cdfb043\",\n    \"git_blob\": \"e93e3fcb2ca76543e2b88dd9e76d29cf96123da8\",\n    \"mode\": 420\n  },\n  \"tests/test_linux_clock_mult_shift_native_cases.py\": {\n    \"bytes\": 15759,\n    \"sha256\": \"366573c991e0e07298784ba1c46cf6f228b785021b870d58b686ca3da2e3eeef\",\n    \"git_blob\": \"8c89dbb1cdfd10fdb1663d0450840920fb907dcb\",\n    \"mode\": 420\n  },\n  \"docs/native-linux-clock-mult-shift-v1-integration.md\": {\n    \"bytes\": 7035,\n    \"sha256\": \"7437e81957ec831b6721f93ff43c08a0e54e0caba3ff561e145d71f34ae2b288\",\n    \"git_blob\": \"56ae197dad2e9da6ed0775f909535c38ae403714\",\n    \"mode\": 420\n  }\n}''')",
    "count": 1,
    "position": 384091
  },
  {
    "label": "bind actual current bytes and modes in LIMITS_CURRENT_FILES",
    "old": "LIMITS_CURRENT_FILES = json.loads(r'''{\n  \"tests/linux_time64_native.py\": {\n    \"bytes\": 52031,\n    \"git_blob\": \"bb3528ef754a086c5851d4cb9f6e7cbbe47b35b9\",\n    \"mode\": 420,\n    \"sha256\": \"d70bce7de5284c060df9a88beea4118833c4484bf15f625ec9cf741bbc7b370e\"\n  },\n  \"tools/run_linux_ktime_leaf_checks.py\": {\n    \"bytes\": 75866,\n    \"git_blob\": \"bcb54c934822b86a8241ae82eaa7c32129733a3a\",\n    \"mode\": 420,\n    \"sha256\": \"2f3c6059816b543076651fb5cc4b1df3e98efa5f2ce56e75fd6c01499dcecd24\"\n  },\n  \"tools/linux_time64_native.mk\": {\n    \"bytes\": 13170,\n    \"git_blob\": \"f10b63615d7418faa1198f2c3214b9683964d90a\",\n    \"mode\": 420,\n    \"sha256\": \"99257babc7075387970cff9d861c61350d0562ad8159a7e9ed5bf108b73b5490\"\n  },\n  \".github/workflows/native-linux-time64-values-v1.yml\": {\n    \"bytes\": 13837,\n    \"git_blob\": \"91a1e900a555fbdc172eade441e94cc1006b04d7\",\n    \"mode\": 420,\n    \"sha256\": \"ffa4ee62385ac5f3133fa85c772b6513035315f53d43a3a83d5099062445dc6c\"\n  },\n  \"docs/native-linux-clocksource-limits-v1-shared-integration.md\": {\n    \"bytes\": 6504,\n    \"sha256\": \"94399aa3fe3ec688e6a4da3b29ae41633cf7179e5e7a12955cc5d7dbb25371d9\",\n    \"git_blob\": \"871bb3178864e9e55d4c10388d6757cb84af8b17\",\n    \"mode\": 420\n  },\n  \"docs/native-linux-clocksource-limits-v1-native-integration.md\": {\n    \"bytes\": 9710,\n    \"git_blob\": \"b558fc24dc276cc9634396f2589115c37e6902a7\",\n    \"mode\": 420,\n    \"sha256\": \"252ad5a20de034934c44179b0d32e5c718a3daada6592fdcb58f5d42a64dc4a0\"\n  },\n  \"tests/linux_clocksource_limits_native_cases.py\": {\n    \"bytes\": 7785,\n    \"git_blob\": \"31d7b1aa89bf70e7b8d0393e1dfc988ed85adfff\",\n    \"mode\": 420,\n    \"sha256\": \"6e60507f77c0c7bf0d2f334f59b52ddc2c2f63ac8e0df3ff0011c0c516cb753d\"\n  },\n  \"tests/test_linux_clocksource_limits_native_cases.py\": {\n    \"bytes\": 21416,\n    \"git_blob\": \"72b2ba20d8a7bcf7dc8ea188c91c917a71819ef6\",\n    \"mode\": 420,\n    \"sha256\": \"a3cf9a9a5c48b3654ec1a217592cd5b40c0e8e995c0c244a6d10e0e91e5389b4\"\n  }\n}''')",
    "new": "LIMITS_CURRENT_FILES = json.loads(r'''{\n  \"tests/linux_time64_native.py\": {\n    \"bytes\": 52435,\n    \"git_blob\": \"37f22aa8a2dc3b56d7ab7691b0bf8def1c8d40c9\",\n    \"mode\": 420,\n    \"sha256\": \"9ea45cd65d69205c9e057d5ac19409b3463b85f806a38505062f204b6c9307f9\"\n  },\n  \"tools/run_linux_ktime_leaf_checks.py\": {\n    \"bytes\": 83208,\n    \"git_blob\": \"069906751ead2313303f0f7aa0b102e2b3920b5b\",\n    \"mode\": 420,\n    \"sha256\": \"26d68d8d0235281e18b468068d409bf5b02f76ad0d450c76b7d0389ed334ad4f\"\n  },\n  \"tools/linux_time64_native.mk\": {\n    \"bytes\": 13447,\n    \"git_blob\": \"1575be9e0a2d1ca170657e91e8566aecc46f97d8\",\n    \"mode\": 420,\n    \"sha256\": \"3266c14f7743b4591042800d90db9bafef401a10125df92ba2ac66c22c46201f\"\n  },\n  \".github/workflows/native-linux-time64-values-v1.yml\": {\n    \"bytes\": 14630,\n    \"git_blob\": \"204ada9b6fc44a1e996c2278c70b475b9e1b96a0\",\n    \"mode\": 420,\n    \"sha256\": \"2a1db9c5d724b4e6b9a397df40b482916da719aa6d1b1de33e7cfeb6aec4d627\"\n  },\n  \"docs/native-linux-clocksource-limits-v1-shared-integration.md\": {\n    \"bytes\": 6504,\n    \"sha256\": \"94399aa3fe3ec688e6a4da3b29ae41633cf7179e5e7a12955cc5d7dbb25371d9\",\n    \"git_blob\": \"871bb3178864e9e55d4c10388d6757cb84af8b17\",\n    \"mode\": 420\n  },\n  \"docs/native-linux-clocksource-limits-v1-native-integration.md\": {\n    \"bytes\": 9710,\n    \"git_blob\": \"b558fc24dc276cc9634396f2589115c37e6902a7\",\n    \"mode\": 420,\n    \"sha256\": \"252ad5a20de034934c44179b0d32e5c718a3daada6592fdcb58f5d42a64dc4a0\"\n  },\n  \"tests/linux_clocksource_limits_native_cases.py\": {\n    \"bytes\": 7785,\n    \"git_blob\": \"31d7b1aa89bf70e7b8d0393e1dfc988ed85adfff\",\n    \"mode\": 420,\n    \"sha256\": \"6e60507f77c0c7bf0d2f334f59b52ddc2c2f63ac8e0df3ff0011c0c516cb753d\"\n  },\n  \"tests/test_linux_clocksource_limits_native_cases.py\": {\n    \"bytes\": 21416,\n    \"git_blob\": \"72b2ba20d8a7bcf7dc8ea188c91c917a71819ef6\",\n    \"mode\": 420,\n    \"sha256\": \"a3cf9a9a5c48b3654ec1a217592cd5b40c0e8e995c0c244a6d10e0e91e5389b4\"\n  }\n}''')",
    "count": 1,
    "position": 437109
  },
  {
    "label": "bind actual current bytes and modes in CLOCKEVENT_CURRENT_FILES",
    "old": "CLOCKEVENT_CURRENT_FILES = json.loads(r'''{\n  \".github/workflows/native-linux-time64-values-v1.yml\": {\n    \"bytes\": 13837,\n    \"git_blob\": \"91a1e900a555fbdc172eade441e94cc1006b04d7\",\n    \"mode\": 420,\n    \"sha256\": \"ffa4ee62385ac5f3133fa85c772b6513035315f53d43a3a83d5099062445dc6c\"\n  },\n  \"tests/linux_time64_native.py\": {\n    \"bytes\": 52031,\n    \"git_blob\": \"bb3528ef754a086c5851d4cb9f6e7cbbe47b35b9\",\n    \"mode\": 420,\n    \"sha256\": \"d70bce7de5284c060df9a88beea4118833c4484bf15f625ec9cf741bbc7b370e\"\n  },\n  \"tools/linux_time64_native.mk\": {\n    \"bytes\": 13170,\n    \"git_blob\": \"f10b63615d7418faa1198f2c3214b9683964d90a\",\n    \"mode\": 420,\n    \"sha256\": \"99257babc7075387970cff9d861c61350d0562ad8159a7e9ed5bf108b73b5490\"\n  },\n  \"tools/run_linux_ktime_leaf_checks.py\": {\n    \"bytes\": 75866,\n    \"git_blob\": \"bcb54c934822b86a8241ae82eaa7c32129733a3a\",\n    \"mode\": 420,\n    \"sha256\": \"2f3c6059816b543076651fb5cc4b1df3e98efa5f2ce56e75fd6c01499dcecd24\"\n  }\n}''')",
    "new": "CLOCKEVENT_CURRENT_FILES = json.loads(r'''{\n  \".github/workflows/native-linux-time64-values-v1.yml\": {\n    \"bytes\": 14630,\n    \"git_blob\": \"204ada9b6fc44a1e996c2278c70b475b9e1b96a0\",\n    \"mode\": 420,\n    \"sha256\": \"2a1db9c5d724b4e6b9a397df40b482916da719aa6d1b1de33e7cfeb6aec4d627\"\n  },\n  \"tests/linux_time64_native.py\": {\n    \"bytes\": 52435,\n    \"git_blob\": \"37f22aa8a2dc3b56d7ab7691b0bf8def1c8d40c9\",\n    \"mode\": 420,\n    \"sha256\": \"9ea45cd65d69205c9e057d5ac19409b3463b85f806a38505062f204b6c9307f9\"\n  },\n  \"tools/linux_time64_native.mk\": {\n    \"bytes\": 13447,\n    \"git_blob\": \"1575be9e0a2d1ca170657e91e8566aecc46f97d8\",\n    \"mode\": 420,\n    \"sha256\": \"3266c14f7743b4591042800d90db9bafef401a10125df92ba2ac66c22c46201f\"\n  },\n  \"tools/run_linux_ktime_leaf_checks.py\": {\n    \"bytes\": 83208,\n    \"git_blob\": \"069906751ead2313303f0f7aa0b102e2b3920b5b\",\n    \"mode\": 420,\n    \"sha256\": \"26d68d8d0235281e18b468068d409bf5b02f76ad0d450c76b7d0389ed334ad4f\"\n  }\n}''')",
    "count": 1,
    "position": 504699
  },
  {
    "label": "normalize exact nsecs before earlier clockevent ancestors",
    "old": "def restore_clockevent_if_current(source):\n    \"\"\"Normalize only exact published-parent/candidate texts, never arbitrary edits.\"\"\"\n    actual = static.git_blob(source.encode())",
    "new": "def restore_clockevent_if_current(source):\n    \"\"\"Normalize only exact published-parent/candidate texts, never arbitrary edits.\"\"\"\n    source = restore_nsecs_if_current(source)\n    actual = static.git_blob(source.encode())",
    "count": 1,
    "position": 528617
  },
  {
    "label": "restore complete nsecs controls before older whole-file inverses",
    "old": "def restore_clockevent_control_text(source):\n    if static.git_blob(source.encode()) == CLOCKEVENT_CONTROL_PARENT_GIT:",
    "new": "def restore_clockevent_control_text(source):\n    source = restore_nsecs_control_text(source)\n    if static.git_blob(source.encode()) == CLOCKEVENT_CONTROL_PARENT_GIT:",
    "count": 1,
    "position": 529318
  },
  {
    "label": "historical clockevent setup binds its complete exact native",
    "old": "class ClockeventIntegrationControls(unittest.TestCase):\n    @classmethod\n    def setUpClass(cls):\n        cls.current = (ROOT / \"tests/linux_time64_native.py\").read_text()",
    "new": "class ClockeventIntegrationControls(unittest.TestCase):\n    @classmethod\n    def setUpClass(cls):\n        cls.current = restore_nsecs_if_current((ROOT / \"tests/linux_time64_native.py\").read_text())",
    "count": 1,
    "position": 534694
  },
  {
    "label": "historical complete inverse and original mutation controls bind exact parent",
    "old": "    def test_clockevent_full_inverse_and_all_102_prior_shared_methods(self):\n        parent = (ROOT / CLOCKEVENT_CONTROL_PARENT).read_text()\n        self.assertEqual(static.git_blob(parent.encode()), CLOCKEVENT_CONTROL_PARENT_GIT)\n        current = Path(__file__).read_text()\n        prior, actual = clockevent_prior_methods(parent), clockevent_prior_methods(current)\n        self.assertEqual(set(prior), set(actual))\n        changed = {key for key in prior if prior[key] != actual[key]}\n        self.assertEqual(changed, {\n            (\"LimitsIntegrationControls\", \"test_limits_full_inverse_and_all_ninety_prior_methods\"),\n            (\"LimitsIntegrationControls\", \"test_actual_limits_eighth_launcher_branch_collects_all_original_lists\"),\n            (\"LimitsIntegrationControls\", \"test_actual_limits_make_workflow_inverse_and_all_trigger_paths\")})\n        self.assertEqual(sum(prior[key] == actual[key] for key in prior), 99)\n        self.assertEqual(restore_clockevent_control_text(current), parent)\n        self.assertEqual(static.git_blob(self.ancestor.encode()), LIMITS_NATIVE_GIT)\n        for edits, raw, actual_git, old_git in (\n            (CLOCKEVENT_NATIVE_EDITS, self.current, CLOCKEVENT_NATIVE_GIT, LIMITS_NATIVE_GIT),\n            (CLOCKEVENT_LAUNCHER_EDITS, (ROOT/CYC_LAUNCHER).read_text(),\n             CLOCKEVENT_LAUNCHER_GIT, LIMITS_LAUNCHER_GIT),\n            (CLOCKEVENT_MAKE_EDITS, (ROOT/\"tools/linux_time64_native.mk\").read_text(),\n             CLOCKEVENT_MAKE_GIT, LIMITS_MAKE_GIT),\n            (CLOCKEVENT_WORKFLOW_EDITS, (ROOT/\".github/workflows/native-linux-time64-values-v1.yml\").read_text(),\n             CLOCKEVENT_WORKFLOW_GIT, LIMITS_WORKFLOW_GIT)):\n            for edit in edits:\n                with self.assertRaises(AssertionError):\n                    restore_limits_text(raw.replace(edit[\"new\"],edit[\"new\"]+\" \",1),\n                                        edits,actual_git,old_git)\n        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])\n",
    "new": "    def test_clockevent_full_inverse_and_all_102_prior_shared_methods(self):\n        parent = (ROOT / CLOCKEVENT_CONTROL_PARENT).read_text()\n        self.assertEqual(static.git_blob(parent.encode()), CLOCKEVENT_CONTROL_PARENT_GIT)\n        current = restore_nsecs_control_text(Path(__file__).read_text())\n        prior, actual = clockevent_prior_methods(parent), clockevent_prior_methods(current)\n        self.assertEqual(set(prior), set(actual))\n        changed = {key for key in prior if prior[key] != actual[key]}\n        self.assertEqual(changed, {\n            (\"LimitsIntegrationControls\", \"test_limits_full_inverse_and_all_ninety_prior_methods\"),\n            (\"LimitsIntegrationControls\", \"test_actual_limits_eighth_launcher_branch_collects_all_original_lists\"),\n            (\"LimitsIntegrationControls\", \"test_actual_limits_make_workflow_inverse_and_all_trigger_paths\")})\n        self.assertEqual(sum(prior[key] == actual[key] for key in prior), 99)\n        self.assertEqual(restore_clockevent_control_text(current), parent)\n        self.assertEqual(static.git_blob(self.ancestor.encode()), LIMITS_NATIVE_GIT)\n        for edits, raw, actual_git, old_git in (\n            (CLOCKEVENT_NATIVE_EDITS, self.current, CLOCKEVENT_NATIVE_GIT, LIMITS_NATIVE_GIT),\n            (CLOCKEVENT_LAUNCHER_EDITS, (ROOT/CYC_LAUNCHER).read_text(),\n             CLOCKEVENT_LAUNCHER_GIT, LIMITS_LAUNCHER_GIT),\n            (CLOCKEVENT_MAKE_EDITS, (ROOT/\"tools/linux_time64_native.mk\").read_text(),\n             CLOCKEVENT_MAKE_GIT, LIMITS_MAKE_GIT),\n            (CLOCKEVENT_WORKFLOW_EDITS, (ROOT/\".github/workflows/native-linux-time64-values-v1.yml\").read_text(),\n             CLOCKEVENT_WORKFLOW_GIT, LIMITS_WORKFLOW_GIT)):\n            raw = restore_nsecs_if_current(raw)\n            self.assertEqual(static.git_blob(raw.encode()), actual_git)\n            for edit in edits:\n                with self.assertRaises(AssertionError):\n                    restore_limits_text(raw.replace(edit[\"new\"],edit[\"new\"]+\" \",1),\n                                        edits,actual_git,old_git)\n        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])\n",
    "count": 1,
    "position": 535479
  },
  {
    "label": "historical launcher explicitly restores full parent",
    "old": "    def test_actual_clockevent_ninth_launcher_and_complete_original_list_collection(self):\n        current=(ROOT/CYC_LAUNCHER).read_text()\n        parent=restore_limits_text(current,CLOCKEVENT_LAUNCHER_EDITS,\n                                   CLOCKEVENT_LAUNCHER_GIT,LIMITS_LAUNCHER_GIT)\n        self.assertEqual(parent,(ROOT/CLOCKEVENT_LAUNCHER_PARENT).read_text())\n        old,new=literal_assignment(parent,\"COMPONENTS\"),literal_assignment(current,\"COMPONENTS\")\n        self.assertEqual({name:new[name] for name in old},old)\n        self.assertEqual(set(new)-set(old),{CLOCKEVENT_COMPONENT})\n        config=new[CLOCKEVENT_COMPONENT]\n        self.assertEqual(config,CLOCKEVENT_LAUNCHER_CONFIG)\n        self.assertEqual((len(config[\"input_paths\"]),config[\"expected_tests\"],config[\"expected_vectors\"]),\n                         (23,19,7278))\n        old_pins,new_pins=literal_assignment(parent,\"SOURCE_PIN_TABLE\"),literal_assignment(current,\"SOURCE_PIN_TABLE\")\n        self.assertEqual({name:new_pins[name] for name in old_pins},old_pins)\n        self.assertEqual((len(old_pins),len(new_pins)),(131,143))\n        self.assertEqual(sum(row[\"expected_tests\"] for row in new.values()),165)\n        self.assertEqual(sum(row[\"expected_vectors\"] for row in new.values()),72550)\n        for name in (\"under\",\"identity\",\"emit_json\",\"require_root_output\",\"read_inputs\",\"inventory\",\n                     \"copy_stage\",\"exact_tests\",\"mult_shift_evidence\",\"limits_evidence\",\"main\"):\n            self.assertEqual(complete_block(current,name),complete_block(parent,name))\n        body=complete_block(current,\"run_controls\")\n        for edit in reversed(CLOCKEVENT_LAUNCHER_EDITS):\n            if edit[\"new\"] in body:\n                body=body.replace(edit[\"new\"],edit[\"old\"],1)\n        self.assertEqual(body,complete_block(parent,\"run_controls\"))\n        collector=ast.parse(complete_block(current,\"clockevent_evidence\")).body[0]\n        namespace={}\n        exec(compile(ast.Module(body=[collector],type_ignores=[]),\n                     \"clockevent-original-list-collection.pure-control\",\"exec\"),namespace)\n        wide=[{\"word\":(1<<64)-1,\"full_hex\":\"ffffffffffffffff0100000000000000\"}]\n        keys=(\"CORPUS_OBSERVATIONS\",\"GOLDEN_OBSERVATIONS\",\"MUTANT_OBSERVATIONS\",\n              \"DIVIDER_OBSERVATIONS\",\"PROPERTY_OBSERVATIONS\",\"PARSER_OBSERVATIONS\")\n        model={key:copy.deepcopy(wide) for key in keys}\n        spaces={config[\"tests\"][0][0]:model}\n        class OriginalCounter:\n            COUNTERS={\"calls\":7278,\"instructions\":(1<<64)-1}\n        vectors,evidence,counters=namespace[\"clockevent_evidence\"](spaces,config,OriginalCounter)\n        self.assertIs(vectors,model[\"CORPUS_OBSERVATIONS\"])\n        for field,key in zip((\"goldens\",\"mutants\",\"divider\",\"properties\",\"parser\"),keys[1:]):\n            self.assertIs(evidence[field],model[key])\n        self.assertEqual(counters,OriginalCounter.COUNTERS)\n        self.assertIsNot(counters,OriginalCounter.COUNTERS)\n        self.assertEqual(model,{key:wide for key in keys})\n",
    "new": "    def test_actual_clockevent_ninth_launcher_and_complete_original_list_collection(self):\n        current=restore_nsecs_if_current((ROOT/CYC_LAUNCHER).read_text())\n        parent=restore_limits_text(current,CLOCKEVENT_LAUNCHER_EDITS,\n                                   CLOCKEVENT_LAUNCHER_GIT,LIMITS_LAUNCHER_GIT)\n        self.assertEqual(parent,(ROOT/CLOCKEVENT_LAUNCHER_PARENT).read_text())\n        old,new=literal_assignment(parent,\"COMPONENTS\"),literal_assignment(current,\"COMPONENTS\")\n        self.assertEqual({name:new[name] for name in old},old)\n        self.assertEqual(set(new)-set(old),{CLOCKEVENT_COMPONENT})\n        config=new[CLOCKEVENT_COMPONENT]\n        self.assertEqual(config,CLOCKEVENT_LAUNCHER_CONFIG)\n        self.assertEqual((len(config[\"input_paths\"]),config[\"expected_tests\"],config[\"expected_vectors\"]),\n                         (23,19,7278))\n        old_pins,new_pins=literal_assignment(parent,\"SOURCE_PIN_TABLE\"),literal_assignment(current,\"SOURCE_PIN_TABLE\")\n        self.assertEqual({name:new_pins[name] for name in old_pins},old_pins)\n        self.assertEqual((len(old_pins),len(new_pins)),(131,143))\n        self.assertEqual(sum(row[\"expected_tests\"] for row in new.values()),165)\n        self.assertEqual(sum(row[\"expected_vectors\"] for row in new.values()),72550)\n        for name in (\"under\",\"identity\",\"emit_json\",\"require_root_output\",\"read_inputs\",\"inventory\",\n                     \"copy_stage\",\"exact_tests\",\"mult_shift_evidence\",\"limits_evidence\",\"main\"):\n            self.assertEqual(complete_block(current,name),complete_block(parent,name))\n        body=complete_block(current,\"run_controls\")\n        for edit in reversed(CLOCKEVENT_LAUNCHER_EDITS):\n            if edit[\"new\"] in body:\n                body=body.replace(edit[\"new\"],edit[\"old\"],1)\n        self.assertEqual(body,complete_block(parent,\"run_controls\"))\n        collector=ast.parse(complete_block(current,\"clockevent_evidence\")).body[0]\n        namespace={}\n        exec(compile(ast.Module(body=[collector],type_ignores=[]),\n                     \"clockevent-original-list-collection.pure-control\",\"exec\"),namespace)\n        wide=[{\"word\":(1<<64)-1,\"full_hex\":\"ffffffffffffffff0100000000000000\"}]\n        keys=(\"CORPUS_OBSERVATIONS\",\"GOLDEN_OBSERVATIONS\",\"MUTANT_OBSERVATIONS\",\n              \"DIVIDER_OBSERVATIONS\",\"PROPERTY_OBSERVATIONS\",\"PARSER_OBSERVATIONS\")\n        model={key:copy.deepcopy(wide) for key in keys}\n        spaces={config[\"tests\"][0][0]:model}\n        class OriginalCounter:\n            COUNTERS={\"calls\":7278,\"instructions\":(1<<64)-1}\n        vectors,evidence,counters=namespace[\"clockevent_evidence\"](spaces,config,OriginalCounter)\n        self.assertIs(vectors,model[\"CORPUS_OBSERVATIONS\"])\n        for field,key in zip((\"goldens\",\"mutants\",\"divider\",\"properties\",\"parser\"),keys[1:]):\n            self.assertIs(evidence[field],model[key])\n        self.assertEqual(counters,OriginalCounter.COUNTERS)\n        self.assertIsNot(counters,OriginalCounter.COUNTERS)\n        self.assertEqual(model,{key:wide for key in keys})\n",
    "count": 1,
    "position": 550629
  },
  {
    "label": "historical Make and workflow explicitly restore complete parents",
    "old": "    def test_actual_clockevent_make_workflow_inverse_and_segment_aware_closure(self):\n        make=(ROOT/\"tools/linux_time64_native.mk\").read_text()\n        workflow=(ROOT/\".github/workflows/native-linux-time64-values-v1.yml\").read_text()\n        old_make=restore_limits_text(make,CLOCKEVENT_MAKE_EDITS,CLOCKEVENT_MAKE_GIT,LIMITS_MAKE_GIT)\n        old_workflow=restore_limits_text(workflow,CLOCKEVENT_WORKFLOW_EDITS,\n                                        CLOCKEVENT_WORKFLOW_GIT,LIMITS_WORKFLOW_GIT)\n        recipe=('test-linux-time64-clockevent_delta2ns-source:\\n'\n                '\\t$(call time64_alias_logged,clockevent-delta2ns-source,tools/run_linux_ktime_leaf_checks.py'\n                ' --component clockevent_delta2ns --output \"$(TIME64_NATIVE_WORK)/clockevent-delta2ns-source\")\\n')\n        self.assertEqual(make.count(recipe),1)\n        self.assertEqual(make[make.index(\"build-linux-time64-native:\\n\"):],\n                         old_make[old_make.index(\"build-linux-time64-native:\\n\"):])\n        self.assertEqual(make[make.index(\"define time64_alias_logged\\n\"):make.index(\"\\nendef\")],\n                         old_make[old_make.index(\"define time64_alias_logged\\n\"):old_make.index(\"\\nendef\")])\n        new_patterns=[]\n        for event in (\"push\",\"pull_request\"):\n            patterns=clock_workflow_patterns(workflow,event)\n            previous=clock_workflow_patterns(old_workflow,event)\n            additions=[name for name in patterns if name not in previous]\n            self.assertEqual(len(additions),9)\n            self.assertEqual([name for name in patterns if name not in additions],previous)\n            new_patterns.append(additions)\n            for relative in {path.relative_to(ROOT).as_posix() for path in clockevent_inputs()}:\n                self.assertTrue(any(github_path_pattern(relative,pattern) for pattern in patterns),\n                                (event,relative))\n        self.assertEqual(*new_patterns)\n        self.assertFalse(github_path_pattern(\"tests/a/b.py\",\"tests/*\"))\n        self.assertTrue(github_path_pattern(\"tests/a/b.py\",\"tests/**\"))\n        self.assertEqual(workflow.count(\", clockevent_delta2ns]\"),1)\n        self.assertEqual(workflow[workflow.index(\"\\npermissions:\\n\"):].replace(\n            \", clockevent_delta2ns]\",\"]\",1),old_workflow[old_workflow.index(\"\\npermissions:\\n\"):])\n        self.assertEqual(ACTUAL_EXECUTION_EVENTS,[])\n",
    "new": "    def test_actual_clockevent_make_workflow_inverse_and_segment_aware_closure(self):\n        make=restore_nsecs_if_current((ROOT/\"tools/linux_time64_native.mk\").read_text())\n        workflow=restore_nsecs_if_current((ROOT/\".github/workflows/native-linux-time64-values-v1.yml\").read_text())\n        old_make=restore_limits_text(make,CLOCKEVENT_MAKE_EDITS,CLOCKEVENT_MAKE_GIT,LIMITS_MAKE_GIT)\n        old_workflow=restore_limits_text(workflow,CLOCKEVENT_WORKFLOW_EDITS,\n                                        CLOCKEVENT_WORKFLOW_GIT,LIMITS_WORKFLOW_GIT)\n        recipe=('test-linux-time64-clockevent_delta2ns-source:\\n'\n                '\\t$(call time64_alias_logged,clockevent-delta2ns-source,tools/run_linux_ktime_leaf_checks.py'\n                ' --component clockevent_delta2ns --output \"$(TIME64_NATIVE_WORK)/clockevent-delta2ns-source\")\\n')\n        self.assertEqual(make.count(recipe),1)\n        self.assertEqual(make[make.index(\"build-linux-time64-native:\\n\"):],\n                         old_make[old_make.index(\"build-linux-time64-native:\\n\"):])\n        self.assertEqual(make[make.index(\"define time64_alias_logged\\n\"):make.index(\"\\nendef\")],\n                         old_make[old_make.index(\"define time64_alias_logged\\n\"):old_make.index(\"\\nendef\")])\n        new_patterns=[]\n        for event in (\"push\",\"pull_request\"):\n            patterns=clock_workflow_patterns(workflow,event)\n            previous=clock_workflow_patterns(old_workflow,event)\n            additions=[name for name in patterns if name not in previous]\n            self.assertEqual(len(additions),9)\n            self.assertEqual([name for name in patterns if name not in additions],previous)\n            new_patterns.append(additions)\n            for relative in {path.relative_to(ROOT).as_posix() for path in clockevent_inputs()}:\n                self.assertTrue(any(github_path_pattern(relative,pattern) for pattern in patterns),\n                                (event,relative))\n        self.assertEqual(*new_patterns)\n        self.assertFalse(github_path_pattern(\"tests/a/b.py\",\"tests/*\"))\n        self.assertTrue(github_path_pattern(\"tests/a/b.py\",\"tests/**\"))\n        self.assertEqual(workflow.count(\", clockevent_delta2ns]\"),1)\n        self.assertEqual(workflow[workflow.index(\"\\npermissions:\\n\"):].replace(\n            \", clockevent_delta2ns]\",\"]\",1),old_workflow[old_workflow.index(\"\\npermissions:\\n\"):])\n        self.assertEqual(ACTUAL_EXECUTION_EVENTS,[])\n",
    "count": 1,
    "position": 555600
  },
  {
    "label": "actual union before snapshot",
    "old": "    before = clockevent_snapshot()\n",
    "new": "    before = nsecs_snapshot()\n",
    "count": 1,
    "position": 561021
  },
  {
    "label": "actual union after snapshot",
    "old": "    after = clockevent_snapshot()\n",
    "new": "    after = nsecs_snapshot()\n",
    "count": 1,
    "position": 563206
  },
  {
    "label": "retain all142 and add12 actual nsecs controls",
    "old": "    suite = unittest.TestSuite((historical, added, clock, cyc, adapter, mult, mult_adapter, limits, clockevent))\n    assert suite.countTestCases() == 142\n",
    "new": "    nsecs = unittest.defaultTestLoader.loadTestsFromTestCase(NsecsToJiffiesHzIntegrationControls)\n    assert nsecs.countTestCases() == 12\n    suite = unittest.TestSuite((historical, added, clock, cyc, adapter, mult, mult_adapter, limits, clockevent, nsecs))\n    assert suite.countTestCases() == 154\n",
    "count": 1,
    "position": 562991
  },
  {
    "label": "current nsecs scope and complete synthetic evidence are separate from machine credit",
    "old": "    static.write_json(OUTPUT / \"report.json\", report)\n",
    "new": "    report.update({\n        \"source_revision\": \"nsecs-to-jiffies-hz-native-integration-source-r1\",\n        \"current_native_git\": NSECS_NATIVE_GIT, \"current_launcher_git\": NSECS_LAUNCHER_GIT,\n        \"current_static_git\": THREE_STATIC_GIT,\n        \"retained_prior_shared_methods\": 114, \"retained_prior_shared_methods_whole\": 111,\n        \"prior_shared_methods_extended_by_explicit_parent_restoration\": 3,\n        \"retained_adapter_methods\": 28, \"new_nsecs_integration_controls\": 12,\n        \"nsecs_original_source21_reexecuted\": False,\n        \"nsecs_independent_adapter16_reexecuted\": False,\n        \"nsecs_original_source21_report\": \"a64b8a58603cb16334f27d2feae21772c6913be2\",\n        \"nsecs_independent_adapter16_report\": \"50f20601c23ed9903efc76d10f35fbce1d5120d0\",\n        \"nsecs_corpus_vectors\": 14828 if result.wasSuccessful() else None,\n        \"nsecs_synthetic_observer\": NSECS_SYNTHETIC_EVIDENCE,\n        \"nsecs_actual_native_calls\": 0, \"nsecs_native_plan_calls\": 118624,\n        \"nsecs_native_plan_journal_events\": 237248,\n        \"nsecs_native_plan_alignments\": list(range(8)),\n        \"nsecs_native_plan_complete_root_span_bytes\": 8960048,\n        \"nsecs_source_pins\": NSECS_SOURCE_PINS,\n        \"nsecs_prior_control_parent\": NSECS_CONTROL_PARENT_GIT,\n        \"current_candidate_control_scope\": (\n            \"Previous142 controls retained:111 whole shared methods,three explicit full-parent \"\n            \"restorations,and28 unchanged earlier adapter methods. Twelve current supplied-HZ \"\n            \"nsecs checks include118624 complete synthetic observations,never native calls.\"),\n        \"source_scope\": (\n            \"Explicit240-path union of prior217 and all31 frozen nsecs adapter sources,\"\n            \"new guide and two full parent data fixtures. No complete native/launcher import;\"\n            \"named pure functions and independent models only. Original nsecs21/adapter16 \"\n            \"are not rerun. Future native build closure is separate.\"),\n    })\n    static.write_json(OUTPUT / \"report.json\", report)\n",
    "count": 1
  }
]""")
NSECS_SYNTHETIC_EVIDENCE = {}

def restore_nsecs_control_text(source):
    """Restore the complete exact clockevent control parent before its historical checks."""
    source = restore_units_control_text(source)
    if static.git_blob(source.encode()) == NSECS_CONTROL_PARENT_GIT:
        return source
    assert source.count(NSECS_BLOCK_START) == source.count(NSECS_BLOCK_END) == 1
    start = source.index(NSECS_BLOCK_START)
    end = source.index(NSECS_BLOCK_END, start) + len(NSECS_BLOCK_END)
    source = source[:start] + source[end:]
    for edit in reversed(NSECS_OUTSIDE_EDITS):
        assert source.count(edit["new"]) == edit.get("count", 1)
        source = source.replace(edit["new"], edit["old"])
    assert static.git_blob(source.encode()) == NSECS_CONTROL_PARENT_GIT
    return source


def nsecs_parent_inputs():
    return clockevent_inputs()


def restore_nsecs_text(source, edits, current_git, parent_git):
    """Accept only exact complete current/parent bytes, and prove every inverse."""
    actual = static.git_blob(source.encode())
    if actual == parent_git:
        return source
    assert actual == current_git
    for edit in reversed(edits):
        assert source.count(edit["new"]) == edit.get("count", 1)
        source = source.replace(edit["new"], edit["old"])
    assert static.git_blob(source.encode()) == parent_git
    return source


def restore_nsecs_if_current(source):
    source = restore_units_if_current(source)
    actual = static.git_blob(source.encode())
    for current, parent, edits in (
        (NSECS_NATIVE_GIT, NSECS_PARENT_NATIVE_GIT, NSECS_NATIVE_EDITS),
        (NSECS_LAUNCHER_GIT, NSECS_PARENT_LAUNCHER_GIT, NSECS_LAUNCHER_EDITS),
        (NSECS_MAKE_GIT, NSECS_PARENT_MAKE_GIT, NSECS_MAKE_EDITS),
        (NSECS_WORKFLOW_GIT, NSECS_PARENT_WORKFLOW_GIT, NSECS_WORKFLOW_EDITS),
    ):
        if actual == current:
            return restore_nsecs_text(source, edits, current, parent)
    return source


def nsecs_inputs():
    return sorted(set(nsecs_parent_inputs()) | {ROOT / name for name in NSECS_SOURCE_PINS}
                  | {ROOT / name for name in NSECS_CURRENT_FILES}
                  | {ROOT / NSECS_CONTROL_PARENT, ROOT / NSECS_LAUNCHER_PARENT})


def nsecs_snapshot():
    result = {}
    for path in nsecs_inputs():
        assert path.resolve() == path and path.is_file() and not path.is_symlink()
        raw = path.read_bytes()
        result[path.relative_to(ROOT).as_posix()] = {
            "bytes": len(raw), "sha256": static.sha(raw),
            "git_blob": static.git_blob(raw), "mode": stat.S_IMODE(path.stat().st_mode)}
    return result


def nsecs_prior_methods(source):
    wanted = set(NSECS_PRIOR_CLASSES)
    lines, result = source.splitlines(keepends=True), {}
    for node in ast.parse(source).body:
        if isinstance(node, ast.ClassDef) and node.name in wanted:
            for child in node.body:
                if isinstance(child, ast.FunctionDef) and child.name.startswith("test_"):
                    result[(node.name, child.name)] = "".join(lines[child.lineno - 1:child.end_lineno])
    assert len(result) == NSECS_PRIOR_METHOD_COUNT
    return result


def nsecs_data_branch(source, root, subject):
    whole = ast.parse(complete_block(source, "source_paths")).body[0]
    expected = ast.parse('if subject["name"] == "nsecs_to_jiffies_hz":\n'
                         '    paths.update(subject["cases"].author_data_paths(ROOT, component=subject["name"]))\n').body[0]
    nodes = [node for node in whole.body
             if isinstance(node, ast.If) and ast.dump(node) == ast.dump(expected)]
    assert len(nodes) == 1
    namespace = {"ROOT": root, "subject": subject, "paths": set()}
    exec(compile(ast.Module(body=nodes, type_ignores=[]),
                 "exact-nsecs-data-insertion.pure-control", "exec"), namespace)
    return namespace["paths"]


def nsecs_observation(case, alignment, functions, subject):
    result, expected = subject["cases"].expected(case)
    roots = []
    for index, value in enumerate(case["args"]):
        if isinstance(value, int):
            continue
        prefix = functions["guard"](index, 0, 32 + alignment)
        suffix = functions["guard"](index, 1, 32)
        base = 0x400000 + index * 0x10000
        roots.append({"index": index, "allocation_address": base,
                      "address": base + len(prefix),
                      "before_hex": (prefix + bytes(value) + suffix).hex(),
                      "after_hex": (prefix + bytes(expected[index]) + suffix).hex()})
    return {"id": case["id"], "entry": case["entry"], "alignment": alignment,
            "result": result, "arguments": functions["encoded_arguments"](case["args"]),
            "roots": roots}


def nsecs_model_journal(subject, functions, rows):
    path = OUTPUT / "nsecs-jiffies-synthetic-observations.jsonl"
    per_entry = {name: 0 for name in NSECS_EXPORTS}
    records = spans = successes = refusals = 0
    with path.open("x", encoding="utf-8") as stream:
        for alignment in functions["campaign_alignments"](subject):
            for case in rows:
                assert case["output_index"] == 2
                observation = nsecs_observation(case, alignment, functions, subject)
                span = functions["validate_observation"](case, alignment, observation, subject)
                assert len(observation["roots"]) == 1
                spans += span
                records += 1
                per_entry[case["entry"]] += 1
                if observation["result"] == 0:
                    successes += 1
                else:
                    assert observation["result"] == (1 << 64) - 22
                    assert all(root["before_hex"] == root["after_hex"]
                               for root in observation["roots"])
                    refusals += 1
                stream.write(json.dumps(observation, sort_keys=True) + "\n")
    assert records == 118624 and per_entry == dict(zip(NSECS_EXPORTS, (108416, 10208)))
    assert successes == 117984 and refusals == 640
    assert spans == 8960048
    raw = path.read_bytes()
    result = {"path": str(path), "bytes": len(raw), "sha256": static.sha(raw),
              "git_blob": static.git_blob(raw), "mode": stat.S_IMODE(path.stat().st_mode),
              "rows": records, "complete_synthetic_root_span_bytes": spans,
              "per_entry": per_entry, "mutable_view_observations": records,
              "view_successes": successes, "view_refusals": refusals,
              "scope": "Independent wide-integer/full-byte model with synthetic roots only; zero native calls"}
    NSECS_SYNTHETIC_EVIDENCE.update(result)
    return result


class NsecsToJiffiesHzIntegrationControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.current = restore_units_if_current((ROOT / "tests/linux_time64_native.py").read_text())
        assert static.git_blob(cls.current.encode()) == NSECS_NATIVE_GIT
        cls.ancestor = restore_nsecs_text(cls.current, NSECS_NATIVE_EDITS,
                                         NSECS_NATIVE_GIT, NSECS_PARENT_NATIVE_GIT)
        cls.helper = (ROOT / "tests/linux_time64_native_static.py").read_bytes()
        assert static.git_blob(cls.helper) == THREE_STATIC_GIT
        cls.functions = pure_clock_functions(cls.current, ROOT)
        cls.subject = cls.functions["component"](NSECS_COMPONENT)
        cls.rows = cls.functions["validate_cases"](cls.subject)

    def test_nsecs_full_inverse_and_all_prior_methods(self):
        parent = (ROOT / NSECS_CONTROL_PARENT).read_text()
        self.assertEqual(static.git_blob(parent.encode()), NSECS_CONTROL_PARENT_GIT)
        current = restore_units_control_text(Path(__file__).read_text())
        prior, actual = nsecs_prior_methods(parent), nsecs_prior_methods(current)
        self.assertEqual(set(prior), set(actual))
        self.assertEqual(sum(prior[key] == actual[key] for key in prior),
                         NSECS_PRIOR_METHOD_COUNT - len(NSECS_PRIOR_METHOD_EDITS))
        for edit in reversed(NSECS_PRIOR_METHOD_EDITS):
            self.assertEqual(current.count(edit["new"]), 1)
            current = current.replace(edit["new"], edit["old"], 1)
        self.assertEqual(nsecs_prior_methods(current), prior)
        current = restore_units_control_text(Path(__file__).read_text())
        start = current.index(NSECS_BLOCK_START)
        end = current.index(NSECS_BLOCK_END, start) + len(NSECS_BLOCK_END)
        restored = current[:start] + current[end:]
        for edit in reversed(NSECS_OUTSIDE_EDITS):
            self.assertEqual(restored.count(edit["new"]), edit.get("count", 1))
            restored = restored.replace(edit["new"], edit["old"])
        self.assertEqual(restored, parent)
        self.assertEqual(static.git_blob(self.ancestor.encode()), NSECS_PARENT_NATIVE_GIT)
        for edit in NSECS_NATIVE_EDITS:
            with self.assertRaises(AssertionError):
                restore_nsecs_text(self.current.replace(edit["new"], edit["new"] + " ", 1),
                                   NSECS_NATIVE_EDITS, NSECS_NATIVE_GIT, NSECS_PARENT_NATIVE_GIT)
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])

    def test_actual_nsecs_registry_and_all_prior_alignment_policies(self):
        old = literal_assignment(self.ancestor, "COMPONENTS")
        corpora = literal_assignment(self.ancestor, "CORPUS_MODULES")
        self.assertEqual(len(old), NSECS_PRIOR_COMPONENT_COUNT)
        self.assertEqual(literal_assignment(self.current, "COMPONENTS"),
                         old | {NSECS_COMPONENT: "linux_nsecs_to_jiffies_hz_v1"})
        self.assertEqual(literal_assignment(self.current, "CORPUS_MODULES"),
                         corpora | {NSECS_COMPONENT: ("linux_nsecs_to_jiffies_hz_native_cases",
                                                      "linux_nsecs_to_jiffies_hz_native_cases")})
        self.assertIs(self.subject["cases"], self.subject["reference"])
        self.assertEqual(self.subject["cases"].__name__, "linux_nsecs_to_jiffies_hz_native_cases")
        self.assertEqual(tuple(self.subject["reference"].EXPORTS), NSECS_EXPORTS)
        previous = pure_clock_functions(self.ancestor, ROOT)
        for name in old:
            for codes in ([1], [1,1,1,1,1,1], [6,7], [1,7], [1,1,1,1,7]):
                sample = {"name": name, "exports": [{"parameter_codes": codes}]}
                self.assertEqual(self.functions["campaign_alignments"](sample),
                                 previous["campaign_alignments"](sample))
        self.assertEqual(self.functions["campaign_alignments"](self.subject), tuple(range(8)))
        self.assertEqual(literal_assignment(self.current, "ALIGNMENTS"), (0,1))

    def test_actual_nsecs_two_exact_records_and_unchanged_u64_admission(self):
        contract = self.subject["contract"]
        records = [[name, 2, [1,1,7], 1, 12, 4, 0, 1] for name in NSECS_EXPORTS]
        self.assertEqual(self.functions["expected_records"](self.subject), records)
        self.assertEqual(static.expected_records(contract), records)
        self.assertEqual(static.composition(contract), {
            "roles": ["time64"], "exports": list(NSECS_EXPORTS), "objects": 1,
            "records": 2, "relocations": 0, "export_count": 2, "metadata_bytes": 672})
        variants = []
        for key, value in (("profile", "other"), ("imports", ["foreign"]),
                           ("import_count", 1), ("export_count", 3)):
            bad = copy.deepcopy(contract); bad[key] = value; variants.append(bad)
        for index, key, value in ((0,"scalar_register_words",7), (1,"metadata_contract",0),
                                  (0,"parameter_codes",[6,6,7]), (1,"effect_mask",-1)):
            bad = copy.deepcopy(contract); bad["exports"][index][key] = value; variants.append(bad)
        for index in range(2):
            bad = copy.deepcopy(contract)
            bad["exports"][index].update(result="bool", result_code=5, canonical_result_values=[0,1])
            variants.append(bad)
        for bad in variants:
            with self.assertRaises(AssertionError):
                static.composition(bad)
        self.assertEqual(static.git_blob(self.helper), THREE_STATIC_GIT)

    def test_actual_nsecs_seventeen_pins_and_component_scoped_ast_insertion(self):
        import linux_nsecs_to_jiffies_hz_native_cases as adapter
        body = complete_block(self.current, "source_paths")
        insertion = ('    if subject["name"] == "nsecs_to_jiffies_hz":\n'
                     '        paths.update(subject["cases"].author_data_paths(ROOT, component=subject["name"]))\n')
        self.assertEqual(body.count(insertion), 1)
        self.assertLess(body.index(insertion), body.index("    pending = list(paths)"))
        self.assertEqual(body.replace(insertion, "", 1), complete_block(self.ancestor, "source_paths"))
        self.assertEqual(nsecs_data_branch(self.current, ROOT, self.subject),
                         {ROOT / pin["path"] for pin in adapter.AUTHOR_DATA_PINS})
        self.assertEqual(len(adapter.AUTHOR_DATA_PINS), 17)
        class ForbiddenCases:
            def author_data_paths(self, *args, **kwargs):
                raise AssertionError("unrelated component must not read nsecs data")
        for name in literal_assignment(self.ancestor, "COMPONENTS"):
            self.assertEqual(nsecs_data_branch(self.current, object(),
                                              {"name": name, "cases": ForbiddenCases()}), set())
        lock_name = "compatibility/native-linux-nsecs-to-jiffies-hz-v1-linux-source-lock.json"
        lock = json.loads((ROOT / lock_name).read_bytes())
        self.assertEqual(len(lock["files"]), 15)
        self.assertTrue(all(row["local_path"] == row["path"] for row in lock["files"]))
        linux_paths = {row["local_path"] for row in lock["files"]}
        self.assertEqual(linux_paths, {pin["path"] for pin in adapter.AUTHOR_DATA_PINS
                                      if pin["path"].startswith("tests/linux_reference/")})
        self.assertEqual(self.functions["locked_linux_paths"](self.subject),
                         {ROOT / lock_name} | {ROOT / name for name in linux_paths})

    def test_actual_nsecs_14828_rows_and_complete_synthetic_journal(self):
        self.assertEqual(len(self.rows), 14828)
        self.assertEqual({name: sum(row["entry"] == name for row in self.rows)
                          for name in NSECS_EXPORTS}, dict(zip(NSECS_EXPORTS, (13552,1276))))
        result = nsecs_model_journal(self.subject, self.functions, self.rows)
        self.assertEqual(result["rows"], 118624)
        self.assertEqual(result["complete_synthetic_root_span_bytes"], 8960048)
        self.assertEqual(result["mutable_view_observations"], 118624)
        self.assertEqual((result["view_successes"],result["view_refusals"]),(117984,640))
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])

    def test_actual_nsecs_full_u64_input_words_output_and_refusals(self):
        mask = (1 << 64) - 1
        for entry in NSECS_EXPORTS:
            case = {"id":"full-raw-words", "entry":entry, "output_index":2,
                    "args":[mask, (1<<63)|100, bytearray(b"\xa5"*8)]}
            status, after = self.subject["cases"].expected(case)
            self.assertEqual(status, 0)
            self.assertEqual(bytes(after[2]), (1844674407370).to_bytes(8,"little"))
            self.assertEqual(tuple(after[:2]),tuple(case["args"][:2]))
            for alignment in range(8):
                good = nsecs_observation(case, alignment, self.functions, self.subject)
                self.assertEqual(self.functions["validate_observation"](case, alignment, good, self.subject),
                                 72 + alignment)
                for index in range(2):
                    words = list(case["args"]); words[index] &= (1<<32)-1
                    changed = dict(good, arguments=self.functions["encoded_arguments"](words))
                    with self.assertRaises(AssertionError):
                        self.functions["validate_observation"](case, alignment, changed, self.subject)
                for wrong in (-1, mask, (1<<63)-1, False, 0.0):
                    with self.assertRaises(AssertionError):
                        self.functions["validate_observation"](
                            case, alignment, dict(good, result=wrong), self.subject)
            for length, hz in ((0,100),(7,100),(9,100),(8,0),(8,11),(8,12288)):
                rejected = {"id":"refused-root", "entry":entry, "output_index":2,
                            "args":[mask, hz, bytearray(b"\x5a"*length)]}
                status, after = self.subject["cases"].expected(rejected)
                self.assertEqual(status, mask - 21)
                self.assertEqual(tuple(after), tuple(rejected["args"]))

    def test_actual_nsecs_observer_refuses_full_output_guard_shape_and_identity_drift(self):
        mask = (1<<64)-1
        for entry in NSECS_EXPORTS:
            for length, hz in ((0,100),(7,100),(8,100),(8,11),(9,100)):
                case = {"id":"nsecs-geometry", "entry":entry, "output_index":2,
                        "args":[mask,hz,bytearray(b"\x96"*length)]}
                for alignment in range(8):
                    good = nsecs_observation(case, alignment, self.functions, self.subject)
                    self.functions["validate_observation"](case, alignment, good, self.subject)
                    root = good["roots"][0]
                    initial, after = bytes.fromhex(root["before_hex"]), bytes.fromhex(root["after_hex"])
                    variants = []
                    for position in {0,31+alignment,len(after)-1,
                                     min(32+alignment,len(after)-1),
                                     min(39+alignment,len(after)-1)}:
                        bad = bytearray(after); bad[position] ^= 1
                        variants.append(dict(root, after_hex=bad.hex()))
                    bad = bytearray(initial); bad[-1] ^= 1
                    variants.extend((dict(root,before_hex=bad.hex()),dict(root,index=1),
                                     dict(root,address=root["address"]+1),
                                     dict(root,allocation_address=-1),
                                     dict(root,address=(1<<64)+root["address"])))
                    for changed in variants:
                        with self.assertRaises(AssertionError):
                            self.functions["validate_observation"](
                                case, alignment, dict(good, roots=[changed]), self.subject)
                    for changed in (dict(good,roots=[]), dict(good,roots=[root,root]),
                                    dict(good,alignment=(alignment+1)%8),
                                    dict(good,entry="unknown"), dict(good,id="changed")):
                        with self.assertRaises(AssertionError):
                            self.functions["validate_observation"](case,alignment,changed,self.subject)
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])

    def test_actual_nsecs_all_machine_functions_and_four_word_marshal_are_unchanged(self):
        old_nodes = [node for node in ast.parse(self.ancestor).body
                     if isinstance(node,(ast.FunctionDef,ast.ClassDef))]
        for node in old_nodes:
            if node.name not in {"source_paths","campaign_alignments"}:
                self.assertEqual(complete_block(self.current,node.name),
                                 complete_block(self.ancestor,node.name),node.name)
        self.assertEqual(len(old_nodes), len([node for node in ast.parse(self.current).body
                                             if isinstance(node,(ast.FunctionDef,ast.ClassDef))]))
        for name in ("run_host","verify_host","loaded_exports","GuardedRoot","validate_observation",
                     "inspect_object","text_binding","measure_stack","build","verify_build"):
            self.assertEqual(complete_block(self.current,name),complete_block(self.ancestor,name))
        self.assertEqual([sum(2 if code in (6,7) else 1 for code in row["parameter_codes"])
                          for row in self.subject["exports"]], [4,4])
        self.assertEqual([[i for i,code in enumerate(row["parameter_codes"]) if code in (6,7)]
                          for row in self.subject["exports"]], [[2],[2]])
        self.assertIn("function.restype = ctypes.c_uint64",complete_block(self.current,"loaded_exports"))
        self.assertNotIn("ctypes.c_bool",self.current)
        self.assertEqual(check_gnu_link_command_contract(self.helper.decode())["recorded_argument_count"],10)


    def test_actual_nsecs_launcher_branch_collects_six_original_lists(self):
        current = restore_units_if_current((ROOT / CYC_LAUNCHER).read_text())
        parent = restore_nsecs_text(current, NSECS_LAUNCHER_EDITS,
                                     NSECS_LAUNCHER_GIT, NSECS_PARENT_LAUNCHER_GIT)
        self.assertEqual(parent, (ROOT / NSECS_LAUNCHER_PARENT).read_text())
        old, new = literal_assignment(parent,"COMPONENTS"), literal_assignment(current,"COMPONENTS")
        self.assertEqual({name:new[name] for name in old}, old)
        self.assertEqual(set(new)-set(old), {NSECS_COMPONENT})
        config = new[NSECS_COMPONENT]
        self.assertEqual(config["tests"], [
            ["tests/test_linux_nsecs_to_jiffies_hz_v1.py","NsecsToJiffiesHzControls",21]])
        self.assertEqual((config["expected_tests"],config["expected_vectors"]),(21,14828))
        self.assertIsNone(config["evidence_env"])
        self.assertEqual(config["evidence_kind"],"nsecs_jiffies_globals")
        self.assertEqual(config["source_commit"],"19b550485241f2966ebacbd75d9573d58379bf5e")
        self.assertEqual(set(config["input_paths"]),set(NSECS_ENTRY_PINS))
        old_pins,new_pins=literal_assignment(parent,"SOURCE_PIN_TABLE"),literal_assignment(current,"SOURCE_PIN_TABLE")
        self.assertEqual({name:new_pins[name] for name in old_pins},old_pins)
        self.assertEqual(new_pins,old_pins | NSECS_ENTRY_PINS)
        self.assertEqual(len(new_pins),NSECS_LAUNCHER_TOTAL_PINS)
        self.assertEqual(sum(row["expected_tests"] for row in new.values()),NSECS_LAUNCHER_TOTAL_TESTS)
        self.assertEqual(sum(row["expected_vectors"] for row in new.values()),NSECS_LAUNCHER_TOTAL_VECTORS)
        for node in ast.parse(parent).body:
            if isinstance(node,ast.FunctionDef) and node.name != "run_controls":
                self.assertEqual(complete_block(current,node.name),complete_block(parent,node.name))
        body=complete_block(current,"run_controls")
        for edit in reversed(NSECS_LAUNCHER_EDITS):
            if edit["new"] in body:
                body=body.replace(edit["new"],edit["old"],1)
        self.assertEqual(body,complete_block(parent,"run_controls"))
        collector=ast.parse(complete_block(current,"nsecs_jiffies_evidence")).body[0]
        namespace={}
        exec(compile(ast.Module(body=[collector],type_ignores=[]),
                     "nsecs-original-list-collection.pure-control","exec"),namespace)
        wide=[{"word":(1<<64)-1,"full_hex":"feffffffffffffff"}]
        keys=("CORPUS_OBSERVATIONS","GOLDEN_OBSERVATIONS","MUTANT_OBSERVATIONS",
              "DIVIDER_OBSERVATIONS","PROPERTY_OBSERVATIONS","PARSER_OBSERVATIONS")
        model={key:copy.deepcopy(wide) for key in keys}
        spaces={config["tests"][-1][0]:model}
        class OriginalCounter:
            COUNTERS={"calls":15698,"returns":15695,"instructions":(1<<64)-1}
        vectors,evidence,counters=namespace["nsecs_jiffies_evidence"](spaces,config,OriginalCounter)
        self.assertIs(vectors,model["CORPUS_OBSERVATIONS"])
        for key,original in (("goldens","GOLDEN_OBSERVATIONS"),("mutants","MUTANT_OBSERVATIONS"),
                             ("divider","DIVIDER_OBSERVATIONS"),("properties","PROPERTY_OBSERVATIONS"),
                             ("parser","PARSER_OBSERVATIONS")):
            self.assertIs(evidence[key],model[original])
        self.assertEqual(counters,OriginalCounter.COUNTERS)
        self.assertIsNot(counters,OriginalCounter.COUNTERS)
        self.assertEqual(model,{key:wide for key in keys})

    def test_actual_nsecs_launcher_stages_exact_27_inputs_and_refuses_drift(self):
        current=(ROOT/CYC_LAUNCHER).read_text()
        config=literal_assignment(current,"COMPONENTS")[NSECS_COMPONENT]
        pins={name:literal_assignment(current,"SOURCE_PIN_TABLE")[name] for name in config["input_paths"]}
        self.assertEqual(pins,NSECS_ENTRY_PINS)
        self.assertEqual(len(pins),27)
        self.assertNotIn("docs/native-linux-nsecs-to-jiffies-hz-v1-draft.md",pins)
        functions=pure_leaf_entry_filesystem(current)
        with tempfile.TemporaryDirectory(prefix="nsecs-entry-",dir=OUTPUT) as folder:
            base=Path(folder).resolve()
            before,buffers=functions["read_inputs"](ROOT,pins)
            stage=base/"HeptaKernel"
            staged=functions["copy_stage"](ROOT,stage,before,buffers,pins)
            self.assertEqual(functions["inventory"](stage,pins),set(pins))
            self.assertEqual({name:{key:row[key] for key in ("bytes","sha256","git_blob","mode")}
                              for name,row in staged.items()},pins)
            for path,class_name,count in config["tests"]:
                self.assertEqual(len(functions["exact_tests"](buffers[path],class_name,count)),count)
            victim=stage/"src/linux_nsecs_to_jiffies_hz_v1.hepta"
            raw=victim.read_bytes();victim.write_bytes(raw+b"\n")
            with self.assertRaises(ValueError):
                functions["read_inputs"](stage,pins)
            victim.write_bytes(raw);victim.chmod(0o600)
            with self.assertRaises(ValueError):
                functions["read_inputs"](stage,pins)
            victim.chmod(0o644)
            extra=stage/"undeclared";extra.write_bytes(b"x")
            with self.assertRaises(ValueError):
                functions["inventory"](stage,pins)
            extra.unlink()
            self.assertEqual(set(functions["read_inputs"](stage,pins)[0]),set(pins))
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])


    def test_actual_nsecs_make_workflow_inverse_and_all_trigger_paths(self):
        make=restore_units_if_current((ROOT/"tools/linux_time64_native.mk").read_text())
        workflow=restore_units_if_current((ROOT/".github/workflows/native-linux-time64-values-v1.yml").read_text())
        previous_make=restore_limits_text(make,NSECS_MAKE_EDITS,NSECS_MAKE_GIT,NSECS_PARENT_MAKE_GIT)
        previous_workflow=restore_limits_text(workflow,NSECS_WORKFLOW_EDITS,NSECS_WORKFLOW_GIT,NSECS_PARENT_WORKFLOW_GIT)
        recipe=('test-linux-time64-nsecs_to_jiffies_hz-source:\n'
                '\t$(call time64_alias_logged,nsecs-to-jiffies-hz-source,tools/run_linux_ktime_leaf_checks.py'
                ' --component nsecs_to_jiffies_hz --output "$(TIME64_NATIVE_WORK)/nsecs-to-jiffies-hz-source")\n')
        self.assertEqual(make.count(recipe),1)
        self.assertEqual(make[make.index("build-linux-time64-native:\n"):],
                         previous_make[previous_make.index("build-linux-time64-native:\n"):])
        self.assertEqual(make[make.index("define time64_alias_logged\n"):make.index("\nendef")],
                         previous_make[previous_make.index("define time64_alias_logged\n"):previous_make.index("\nendef")])
        additions=set(NSECS_WORKFLOW_PATH_ADDITIONS)
        for event in ("push","pull_request"):
            current=clock_workflow_patterns(workflow,event)
            before=clock_workflow_patterns(previous_workflow,event)
            self.assertEqual([name for name in current if name not in additions],before)
            self.assertTrue(additions<=set(current))
            for relative in {path.relative_to(ROOT).as_posix() for path in nsecs_inputs()}:
                self.assertTrue(any(github_path_pattern(relative,pattern) for pattern in current),
                                (event,relative))
        self.assertEqual(workflow.count(", nsecs_to_jiffies_hz]"),1)
        self.assertEqual(workflow[workflow.index("\npermissions:\n"):].replace(
            ", nsecs_to_jiffies_hz]","]",1),previous_workflow[previous_workflow.index("\npermissions:\n"):])
        self.assertEqual(ACTUAL_EXECUTION_EVENTS,[])


    def test_actual_nsecs_exact_sources_adapter_mapping_and_full_case_preservation(self):
        for relative,pin in {**NSECS_SOURCE_PINS,**NSECS_CURRENT_FILES}.items():
            path=ROOT/relative
            self.assertTrue(path.resolve()==path and path.is_file() and not path.is_symlink())
            raw=path.read_bytes()
            self.assertEqual({"bytes":len(raw),"sha256":static.sha(raw),"git_blob":static.git_blob(raw),
                              "mode":stat.S_IMODE(path.stat().st_mode)},pin,relative)
        self.assertEqual(static.git_blob((ROOT/NSECS_CONTROL_PARENT).read_bytes()),NSECS_CONTROL_PARENT_GIT)
        self.assertEqual(static.git_blob((ROOT/NSECS_LAUNCHER_PARENT).read_bytes()),NSECS_PARENT_LAUNCHER_GIT)
        self.assertEqual(len(nsecs_parent_inputs()),NSECS_PRIOR_INPUT_COUNT)
        self.assertEqual(len(nsecs_inputs()),NSECS_INPUT_COUNT)
        import linux_nsecs_to_jiffies_hz_v1_cases as original_cases
        import linux_nsecs_to_jiffies_hz_v1_reference as original_reference
        original=tuple(original_cases.cases())
        self.assertEqual(len(original),len(self.rows))
        for initial,row in zip(original,self.rows):
            original_fields=vars(initial)
            self.assertEqual({key:row[key] for key in original_fields},original_fields)
            self.assertEqual((row["id"],row["entry"],row["output_index"]),
                             (initial.name,initial.function,2))
            self.assertEqual(row["args"][:2],(initial.raw_ns,initial.raw_hz))
            self.assertEqual(bytes(row["args"][2]),b"\xa5"*initial.output_length)
            self.assertEqual(set(row),set(original_fields)|{"id","entry","output_index","origin","args"})
            self.assertEqual(row["origin"],"original-supplied-hz-source-corpus")
            before=self.functions["encoded_arguments"](row["args"])
            status,after=self.subject["cases"].expected(row)
            original_status,original_output=original_reference.expected_bytes(
                initial.raw_ns,initial.raw_hz,initial.output_length)
            self.assertEqual(status,original_status)
            self.assertEqual(after[:2],(initial.raw_ns,initial.raw_hz))
            self.assertEqual(bytes(after[2]),bytes(row["args"][2]) if original_output is None else original_output)
            self.assertEqual(self.functions["encoded_arguments"](row["args"]),before)
        self.assertEqual(ACTUAL_EXECUTION_EVENTS,[])


# End current supplied-HZ nsecs integration.


# Begin current jiffies64 units integration; prior nsecs assertions bind exact whole ancestors.
UNITS_COMPONENT = "jiffies64_to_units_hz"
UNITS_NATIVE_GIT = "264d5a949a17af1871b7e170bdc6bec43ea4ed3f"
UNITS_PARENT_NATIVE_GIT = "37f22aa8a2dc3b56d7ab7691b0bf8def1c8d40c9"
UNITS_CONTROL_PARENT_GIT = "07146be810f5392c205ccf50a3a5f689addd4e99"
UNITS_CONTROL_PARENT = "tests/fixtures/linux_jiffies64_to_units_hz_native_integration/test_linux_time64_native_static.nsecs.py.txt"
UNITS_LAUNCHER_GIT = "07dfc489e3992ea0a267e1e7053fad1571e5eeec"
UNITS_PARENT_LAUNCHER_GIT = "069906751ead2313303f0f7aa0b102e2b3920b5b"
UNITS_MAKE_GIT = "35f18772c2283ff8fdc3bbeadc685c20d66cd659"
UNITS_PARENT_MAKE_GIT = "1575be9e0a2d1ca170657e91e8566aecc46f97d8"
UNITS_WORKFLOW_GIT = "21d7f50e885fbe9ce042a6f3db03633f5e2561b3"
UNITS_PARENT_WORKFLOW_GIT = "204ada9b6fc44a1e996c2278c70b475b9e1b96a0"
UNITS_LAUNCHER_PARENT = "tests/fixtures/linux_jiffies64_to_units_hz_native_integration/run_linux_ktime_leaf_checks.nsecs.py.txt"
UNITS_DOC = "docs/native-linux-jiffies64-to-units-hz-native-integration.md"
UNITS_BLOCK_START = "\n# Begin current jiffies64 units integration; prior nsecs assertions bind exact whole ancestors.\n"
UNITS_BLOCK_END = "# End current jiffies64 units integration.\n\n"
UNITS_PRIOR_CLASSES = ("StaticAdmissionControls", "ThreeLeafIntegrationControls",
                       "ClocksourceIntegrationControls", "Cyc2nsIntegrationControls",
                       "MultShiftIntegrationControls", "LimitsIntegrationControls",
                       "ClockeventIntegrationControls", "NsecsToJiffiesHzIntegrationControls")
UNITS_EXPORTS = ("native_linux_jiffies64_to_nsecs_hz_v1", "native_linux_jiffies64_to_msecs_hz_v1")
UNITS_GOLDENS = "tests/fixtures/linux_jiffies64_to_units_hz_v1/literal_goldens.py.txt"
UNITS_SYNTHETIC_EVIDENCE = {}
UNITS_NATIVE_EDITS = json.loads("[{\"label\":\"register immutable supplied-HZ units component\",\"old\":\"    \\\"clockevent_delta2ns\\\": \\\"linux_clockevent_delta2ns_v1\\\",\\n}\",\"new\":\"    \\\"clockevent_delta2ns\\\": \\\"linux_clockevent_delta2ns_v1\\\",\\n    \\\"jiffies64_to_units_hz\\\": \\\"linux_jiffies64_to_units_hz_v1\\\",\\n}\",\"position\":2142,\"count\":1},{\"label\":\"select independent units corpus and oracle adapter\",\"old\":\"    \\\"clockevent_delta2ns\\\": (\\\"linux_clockevent_delta2ns_native_cases\\\", \\\"linux_clockevent_delta2ns_native_cases\\\"),\\n}\",\"new\":\"    \\\"clockevent_delta2ns\\\": (\\\"linux_clockevent_delta2ns_native_cases\\\", \\\"linux_clockevent_delta2ns_native_cases\\\"),\\n    \\\"jiffies64_to_units_hz\\\": (\\\"linux_jiffies64_to_units_hz_native_cases\\\", \\\"linux_jiffies64_to_units_hz_native_cases\\\"),\\n}\",\"position\":3254,\"count\":1},{\"label\":\"complete 19 author data pins only for units\",\"old\":\"    if subject[\\\"name\\\"] == \\\"clockevent_delta2ns\\\":\\n        paths.update(subject[\\\"cases\\\"].author_data_paths(ROOT, component=subject[\\\"name\\\"]))\\n\",\"new\":\"    if subject[\\\"name\\\"] == \\\"clockevent_delta2ns\\\":\\n        paths.update(subject[\\\"cases\\\"].author_data_paths(ROOT, component=subject[\\\"name\\\"]))\\n    if subject[\\\"name\\\"] == \\\"jiffies64_to_units_hz\\\":\\n        paths.update(subject[\\\"cases\\\"].author_data_paths(ROOT, component=subject[\\\"name\\\"]))\\n\",\"position\":19303,\"count\":1},{\"label\":\"explicit eight output offsets only for units\",\"old\":\"    if subject.get(\\\"name\\\") == \\\"clockevent_delta2ns\\\":\\n        return (0, 1, 2, 3, 4, 5, 6, 7)\\n\",\"new\":\"    if subject.get(\\\"name\\\") == \\\"clockevent_delta2ns\\\":\\n        return (0, 1, 2, 3, 4, 5, 6, 7)\\n    if subject.get(\\\"name\\\") == \\\"jiffies64_to_units_hz\\\":\\n        return (0, 1, 2, 3, 4, 5, 6, 7)\\n\",\"position\":40182,\"count\":1}]")
UNITS_LAUNCHER_EDITS = json.loads("[{\"label\":\"append units source24 component at exact previous tail\",\"old\":\"    \\\"source_commit\\\": \\\"19b550485241f2966ebacbd75d9573d58379bf5e\\\"\\n  }\\n}\\nSOURCE_PIN_TABLE = {\",\"new\":\"    \\\"source_commit\\\": \\\"19b550485241f2966ebacbd75d9573d58379bf5e\\\"\\n  },\\n  \\\"jiffies64_to_units_hz\\\": {\\n    \\\"tests\\\": [\\n      [\\n        \\\"tests/test_linux_jiffies64_to_units_hz_v1.py\\\",\\n        \\\"Jiffies64ToUnitsHzControls\\\",\\n        24\\n      ]\\n    ],\\n    \\\"expected_vectors\\\": 27122,\\n    \\\"text_module\\\": \\\"linux_jiffies64_to_units_hz_v1_text\\\",\\n    \\\"evidence_env\\\": None,\\n    \\\"evidence_kind\\\": \\\"jiffies64_units_globals\\\",\\n    \\\"input_paths\\\": [\\n      \\\"compatibility/hia-link-disjoint-toolchain-lock.json\\\",\\n      \\\"compatibility/native-linux-jiffies64-to-units-hz-v1-abi.json\\\",\\n      \\\"compatibility/native-linux-jiffies64-to-units-hz-v1-linux-source-lock.json\\\",\\n      \\\"src/linux_jiffies64_to_units_hz_v1.hepta\\\",\\n      \\\"tests/fixtures/linux_jiffies64_to_units_hz_v1/linux_nsecs_to_jiffies_hz_v1.hepta.txt\\\",\\n      \\\"tests/fixtures/linux_jiffies64_to_units_hz_v1/linux_nsecs_to_jiffies_hz_v1_text.py.txt\\\",\\n      \\\"tests/fixtures/linux_jiffies64_to_units_hz_v1/literal_goldens.py.txt\\\",\\n      \\\"tests/linux_jiffies64_to_units_hz_v1_cases.py\\\",\\n      \\\"tests/linux_jiffies64_to_units_hz_v1_reference.py\\\",\\n      \\\"tests/linux_jiffies64_to_units_hz_v1_text.py\\\",\\n      \\\"tests/linux_reference/clock_mult_shift_locked/arch/x86/include/asm/div64.h\\\",\\n      \\\"tests/linux_reference/clock_mult_shift_locked/include/asm-generic/div64.h\\\",\\n      \\\"tests/linux_reference/jiffies64_locked/include/linux/jiffies.h\\\",\\n      \\\"tests/linux_reference/jiffies_units_locked/kernel/time/timeconst.bc\\\",\\n      \\\"tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h\\\",\\n      \\\"tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h\\\",\\n      \\\"tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h\\\",\\n      \\\"tests/linux_reference/ktime_units_locked/include/linux/types.h\\\",\\n      \\\"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h\\\",\\n      \\\"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h\\\",\\n      \\\"tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h\\\",\\n      \\\"tests/linux_reference/ktime_units_locked/include/vdso/time64.h\\\",\\n      \\\"tests/linux_reference/nsecs_jiffies_locked/include/linux/math.h\\\",\\n      \\\"tests/linux_reference/nsecs_jiffies_locked/include/linux/math64.h\\\",\\n      \\\"tests/linux_reference/nsecs_jiffies_locked/include/vdso/math64.h\\\",\\n      \\\"tests/linux_reference/time64_locked/kernel/time/time.c\\\",\\n      \\\"tests/test_linux_jiffies64_to_units_hz_v1.py\\\",\\n      \\\"tools/author_linux_jiffies64_to_units_hz_v1.py\\\"\\n    ],\\n    \\\"expected_tests\\\": 24,\\n    \\\"source_commit\\\": \\\"a55480689d0832770c4980458c73572db2f70c87\\\"\\n  }\\n}\\nSOURCE_PIN_TABLE = {\",\"count\":1,\"position\":21218},{\"label\":\"append twelve previously absent exact source pins\",\"old\":\"  \\\"tools/author_linux_nsecs_to_jiffies_hz_v1.py\\\": {\\n    \\\"bytes\\\": 31155,\\n    \\\"git_blob\\\": \\\"4a570dacffd7133d79088c67d86a95c8f508c3fd\\\",\\n    \\\"mode\\\": 420,\\n    \\\"sha256\\\": \\\"d85e591f204c911b71854785d104dc695b482f70930997b4aa05fab9e12fcfc4\\\"\\n  }\\n}\",\"new\":\"  \\\"tools/author_linux_nsecs_to_jiffies_hz_v1.py\\\": {\\n    \\\"bytes\\\": 31155,\\n    \\\"git_blob\\\": \\\"4a570dacffd7133d79088c67d86a95c8f508c3fd\\\",\\n    \\\"mode\\\": 420,\\n    \\\"sha256\\\": \\\"d85e591f204c911b71854785d104dc695b482f70930997b4aa05fab9e12fcfc4\\\"\\n  },\\n  \\\"compatibility/native-linux-jiffies64-to-units-hz-v1-abi.json\\\": {\\n    \\\"bytes\\\": 4077,\\n    \\\"git_blob\\\": \\\"c6aa0d4d3e21e50fb8cf5e637c416cb85296c298\\\",\\n    \\\"mode\\\": 420,\\n    \\\"sha256\\\": \\\"4fcbc1897f52a617a16da5d55c9c14d2e510128ba2e033f57a9f73220058fb9e\\\"\\n  },\\n  \\\"compatibility/native-linux-jiffies64-to-units-hz-v1-linux-source-lock.json\\\": {\\n    \\\"bytes\\\": 10596,\\n    \\\"git_blob\\\": \\\"2487e0061669826d62dd63ae741a8ca20f99b7b4\\\",\\n    \\\"mode\\\": 420,\\n    \\\"sha256\\\": \\\"3313adf3369f85e2dfb287b52a2d7df0cd42b6b1537edd7b32da5010fa7f1459\\\"\\n  },\\n  \\\"src/linux_jiffies64_to_units_hz_v1.hepta\\\": {\\n    \\\"bytes\\\": 9160,\\n    \\\"git_blob\\\": \\\"1de5eafa37dec2cf0e469acf5f3150604cfda6a1\\\",\\n    \\\"mode\\\": 420,\\n    \\\"sha256\\\": \\\"4e0571b7efb44eb63faad5714f4bac1d2152df4ea6d75ae08b69127dd6915a85\\\"\\n  },\\n  \\\"tests/fixtures/linux_jiffies64_to_units_hz_v1/linux_nsecs_to_jiffies_hz_v1.hepta.txt\\\": {\\n    \\\"bytes\\\": 7695,\\n    \\\"git_blob\\\": \\\"175bb2f1694e7dce36b582fe8af4c7af4624592a\\\",\\n    \\\"mode\\\": 420,\\n    \\\"sha256\\\": \\\"1fe3eb582a0ab99f56568d0a1141a1bc0d8dc02d6e560fcd7b59830620c3af0b\\\"\\n  },\\n  \\\"tests/fixtures/linux_jiffies64_to_units_hz_v1/linux_nsecs_to_jiffies_hz_v1_text.py.txt\\\": {\\n    \\\"bytes\\\": 18136,\\n    \\\"git_blob\\\": \\\"feaafa1aa086ab9d6e1b30bd8d23f2ac5491bf88\\\",\\n    \\\"mode\\\": 420,\\n    \\\"sha256\\\": \\\"b9cee71b74c326a4dd3e44921e0fec55bcb12bd8b8281ecde86e23c8b855cc6a\\\"\\n  },\\n  \\\"tests/fixtures/linux_jiffies64_to_units_hz_v1/literal_goldens.py.txt\\\": {\\n    \\\"bytes\\\": 2814,\\n    \\\"git_blob\\\": \\\"c800f209829e9c1f1ae20ead4058c63adba9de27\\\",\\n    \\\"mode\\\": 420,\\n    \\\"sha256\\\": \\\"6a70b73ab6cc5b8ba63f25d79d0e1d3c716a0691958483265ae8102cefc4bd1c\\\"\\n  },\\n  \\\"tests/linux_jiffies64_to_units_hz_v1_cases.py\\\": {\\n    \\\"bytes\\\": 3454,\\n    \\\"git_blob\\\": \\\"a1b7c34055baf3e6be00cd46a717cb78d6757913\\\",\\n    \\\"mode\\\": 420,\\n    \\\"sha256\\\": \\\"8b9a35986d1227cf82fea22ffee1b3d57adc767f28ecac1a29e73ff32b21c248\\\"\\n  },\\n  \\\"tests/linux_jiffies64_to_units_hz_v1_reference.py\\\": {\\n    \\\"bytes\\\": 2111,\\n    \\\"git_blob\\\": \\\"0270c3a66e604611a83182090260608697c0c9aa\\\",\\n    \\\"mode\\\": 420,\\n    \\\"sha256\\\": \\\"fcd474f70022a0d85d2e2a969befdbd80437421ca9b83b025cb6f690536eba23\\\"\\n  },\\n  \\\"tests/linux_jiffies64_to_units_hz_v1_text.py\\\": {\\n    \\\"bytes\\\": 19108,\\n    \\\"git_blob\\\": \\\"42a0088ad9f8fa7f2ed2edf20b4c9f1c606bce7a\\\",\\n    \\\"mode\\\": 420,\\n    \\\"sha256\\\": \\\"b3b94e736e161eda8f8675cc1fe7d6bea6525988fd44a4279e2ae2fe72c9e73f\\\"\\n  },\\n  \\\"tests/linux_reference/jiffies_units_locked/kernel/time/timeconst.bc\\\": {\\n    \\\"bytes\\\": 3093,\\n    \\\"git_blob\\\": \\\"7ed0e0fb583137f7137f803e4003ccd5a00ec73c\\\",\\n    \\\"mode\\\": 420,\\n    \\\"sha256\\\": \\\"f27a270da894e3019711dda7e44730537db01e94f4838ad56a5cfe6a9ea88000\\\"\\n  },\\n  \\\"tests/test_linux_jiffies64_to_units_hz_v1.py\\\": {\\n    \\\"bytes\\\": 54436,\\n    \\\"git_blob\\\": \\\"064fd75c757fb24319caf51a965ee28cc3314c8d\\\",\\n    \\\"mode\\\": 420,\\n    \\\"sha256\\\": \\\"3b953944880e1be20e9a97e2b40274f858047dadcee64f7b8b04fc7dca189a03\\\"\\n  },\\n  \\\"tools/author_linux_jiffies64_to_units_hz_v1.py\\\": {\\n    \\\"bytes\\\": 38514,\\n    \\\"git_blob\\\": \\\"7a867c69c7ed1e83227aa244c14ce313ece79ce9\\\",\\n    \\\"mode\\\": 420,\\n    \\\"sha256\\\": \\\"51cc8766c58af908985756cffd3bbf2fe8b2276d8b61ea54ac6b62b4f53a9b0f\\\"\\n  }\\n}\",\"count\":1,\"position\":62475},{\"label\":\"add exact seven-list collector\",\"old\":\"\\ndef run_controls(\",\"new\":\"\\ndef jiffies64_units_evidence(namespaces, config, text_module):\\n    \\\"\\\"\\\"Retain all seven original lists and raw counters; do not replay a model.\\\"\\\"\\\"\\n    model = namespaces.get(config[\\\"tests\\\"][-1][0], {})\\n    vectors = model.get(\\\"CORPUS_OBSERVATIONS\\\", [])\\n    evidence = {\\n        \\\"goldens\\\": model.get(\\\"GOLDEN_OBSERVATIONS\\\", []),\\n        \\\"mutants\\\": model.get(\\\"MUTANT_OBSERVATIONS\\\", []),\\n        \\\"gcd\\\": model.get(\\\"GCD_OBSERVATIONS\\\", []),\\n        \\\"divider\\\": model.get(\\\"DIVIDER_OBSERVATIONS\\\", []),\\n        \\\"properties\\\": model.get(\\\"PROPERTY_OBSERVATIONS\\\", []),\\n        \\\"parser\\\": model.get(\\\"PARSER_OBSERVATIONS\\\", []),\\n        \\\"scope\\\": \\\"Original supplied-HZ jiffies64 source/model observations; no replay or new oracle\\\",\\n    }\\n    counters = {} if text_module is None else dict(text_module.COUNTERS)\\n    return vectors, evidence, counters\\n\\n\\ndef run_controls(\",\"count\":1,\"position\":73440},{\"label\":\"route only new observation kind\",\"old\":\"        elif config[\\\"evidence_kind\\\"] == \\\"limits_globals\\\":\",\"new\":\"        elif config[\\\"evidence_kind\\\"] == \\\"jiffies64_units_globals\\\":\\n            vectors, evidence, interpreter_counters = jiffies64_units_evidence(\\n                namespaces, config, sys.modules.get(config[\\\"text_module\\\"]))\\n        elif config[\\\"evidence_kind\\\"] == \\\"limits_globals\\\":\",\"count\":1,\"position\":82922}]")
UNITS_MAKE_EDITS = json.loads("[{\"label\":\"declare units source target\",\"old\":\".PHONY: test-linux-time64-ktime_order-source test-linux-time64-ktime_set-source test-linux-time64-ktime_add_safe-source test-linux-time64-ktime_delta-source test-linux-time64-clocksource_delta-source test-linux-time64-clocksource_cyc2ns-source test-linux-time64-clock_mult_shift-source test-linux-time64-clocksource_limits-source test-linux-time64-clockevent_delta2ns-source test-linux-time64-nsecs_to_jiffies_hz-source\",\"new\":\".PHONY: test-linux-time64-ktime_order-source test-linux-time64-ktime_set-source test-linux-time64-ktime_add_safe-source test-linux-time64-ktime_delta-source test-linux-time64-clocksource_delta-source test-linux-time64-clocksource_cyc2ns-source test-linux-time64-clock_mult_shift-source test-linux-time64-clocksource_limits-source test-linux-time64-clockevent_delta2ns-source test-linux-time64-nsecs_to_jiffies_hz-source test-linux-time64-jiffies64_to_units_hz-source\",\"count\":1,\"position\":8648},{\"label\":\"add logged source24 recipe\",\"old\":\"\\nbuild-linux-time64-native:\\n\",\"new\":\"\\ntest-linux-time64-jiffies64_to_units_hz-source:\\n\\t$(call time64_alias_logged,jiffies64-to-units-hz-source,tools/run_linux_ktime_leaf_checks.py --component jiffies64_to_units_hz --output \\\"$(TIME64_NATIVE_WORK)/jiffies64-to-units-hz-source\\\")\\n\\nbuild-linux-time64-native:\\n\",\"count\":1,\"position\":11283}]")
UNITS_WORKFLOW_EDITS = json.loads("[{\"label\":\"add exact new fixture and timeconst paths to each event\",\"old\":\"      - 'tests/linux_reference/jiffies64_locked/**'\\n\",\"new\":\"      - 'tests/linux_reference/jiffies64_locked/**'\\n      - 'tests/fixtures/linux_jiffies64_to_units_hz_v1/**'\\n      - 'tests/fixtures/linux_jiffies64_to_units_hz_native_adapter/**'\\n      - 'tests/fixtures/linux_jiffies64_to_units_hz_native_integration/**'\\n      - 'tests/linux_reference/jiffies_units_locked/**'\\n\",\"count\":2,\"position\":2770},{\"label\":\"append nineteenth component matrix\",\"old\":\", nsecs_to_jiffies_hz]\",\"new\":\", nsecs_to_jiffies_hz, jiffies64_to_units_hz]\",\"count\":1,\"position\":12112}]")
UNITS_WORKFLOW_PATH_ADDITIONS = json.loads("[\"tests/fixtures/linux_jiffies64_to_units_hz_v1/**\",\"tests/fixtures/linux_jiffies64_to_units_hz_native_adapter/**\",\"tests/fixtures/linux_jiffies64_to_units_hz_native_integration/**\",\"tests/linux_reference/jiffies_units_locked/**\"]")
UNITS_SOURCE_PINS = json.loads("{\"compatibility/hia-link-disjoint-toolchain-lock.json\":{\"bytes\":4436,\"git_blob\":\"a4b8a2a59ba99c11187cd93c8b0ca402088cd28f\",\"mode\":420,\"sha256\":\"c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04\"},\"compatibility/native-linux-jiffies64-to-units-hz-v1-abi.json\":{\"bytes\":4077,\"git_blob\":\"c6aa0d4d3e21e50fb8cf5e637c416cb85296c298\",\"mode\":420,\"sha256\":\"4fcbc1897f52a617a16da5d55c9c14d2e510128ba2e033f57a9f73220058fb9e\"},\"compatibility/native-linux-jiffies64-to-units-hz-v1-linux-source-lock.json\":{\"bytes\":10596,\"git_blob\":\"2487e0061669826d62dd63ae741a8ca20f99b7b4\",\"mode\":420,\"sha256\":\"3313adf3369f85e2dfb287b52a2d7df0cd42b6b1537edd7b32da5010fa7f1459\"},\"src/linux_jiffies64_to_units_hz_v1.hepta\":{\"bytes\":9160,\"git_blob\":\"1de5eafa37dec2cf0e469acf5f3150604cfda6a1\",\"mode\":420,\"sha256\":\"4e0571b7efb44eb63faad5714f4bac1d2152df4ea6d75ae08b69127dd6915a85\"},\"tests/fixtures/linux_jiffies64_to_units_hz_native_adapter/adapter-whole-inverse.json\":{\"bytes\":16761,\"git_blob\":\"61d37668da3ecf5071189878445081ada8380526\",\"mode\":420,\"sha256\":\"a6a008eec20f6dbe6e121ae63f64281de4001655a3f47f6deb74483c9e512208\"},\"tests/fixtures/linux_jiffies64_to_units_hz_native_adapter/linux_nsecs_to_jiffies_hz_native_cases.py.txt\":{\"bytes\":8306,\"git_blob\":\"c81c38b02b06603ebdde23c74797a38d2dd795c4\",\"mode\":420,\"sha256\":\"7456d1e3e9aa6cdf973882689d45af814b6b4e9be333137d4f168e1190a3c10c\"},\"tests/fixtures/linux_jiffies64_to_units_hz_native_adapter/linux_time64_native.0b8c.py.txt\":{\"bytes\":52435,\"git_blob\":\"37f22aa8a2dc3b56d7ab7691b0bf8def1c8d40c9\",\"mode\":420,\"sha256\":\"9ea45cd65d69205c9e057d5ac19409b3463b85f806a38505062f204b6c9307f9\"},\"tests/fixtures/linux_jiffies64_to_units_hz_v1/linux_nsecs_to_jiffies_hz_v1.hepta.txt\":{\"bytes\":7695,\"git_blob\":\"175bb2f1694e7dce36b582fe8af4c7af4624592a\",\"mode\":420,\"sha256\":\"1fe3eb582a0ab99f56568d0a1141a1bc0d8dc02d6e560fcd7b59830620c3af0b\"},\"tests/fixtures/linux_jiffies64_to_units_hz_v1/linux_nsecs_to_jiffies_hz_v1_text.py.txt\":{\"bytes\":18136,\"git_blob\":\"feaafa1aa086ab9d6e1b30bd8d23f2ac5491bf88\",\"mode\":420,\"sha256\":\"b9cee71b74c326a4dd3e44921e0fec55bcb12bd8b8281ecde86e23c8b855cc6a\"},\"tests/fixtures/linux_jiffies64_to_units_hz_v1/literal_goldens.py.txt\":{\"bytes\":2814,\"git_blob\":\"c800f209829e9c1f1ae20ead4058c63adba9de27\",\"mode\":420,\"sha256\":\"6a70b73ab6cc5b8ba63f25d79d0e1d3c716a0691958483265ae8102cefc4bd1c\"},\"tests/linux_jiffies64_to_units_hz_native_cases.py\":{\"bytes\":9671,\"git_blob\":\"75763598e0eb92ed1a69fed19ef0d7e222d4fbc8\",\"mode\":420,\"sha256\":\"a5d253b4dcaf1775dac0345c48bf70a3e59f329db37016a673aa73d07f8adad0\"},\"tests/linux_jiffies64_to_units_hz_v1_cases.py\":{\"bytes\":3454,\"git_blob\":\"a1b7c34055baf3e6be00cd46a717cb78d6757913\",\"mode\":420,\"sha256\":\"8b9a35986d1227cf82fea22ffee1b3d57adc767f28ecac1a29e73ff32b21c248\"},\"tests/linux_jiffies64_to_units_hz_v1_reference.py\":{\"bytes\":2111,\"git_blob\":\"0270c3a66e604611a83182090260608697c0c9aa\",\"mode\":420,\"sha256\":\"fcd474f70022a0d85d2e2a969befdbd80437421ca9b83b025cb6f690536eba23\"},\"tests/linux_jiffies64_to_units_hz_v1_text.py\":{\"bytes\":19108,\"git_blob\":\"42a0088ad9f8fa7f2ed2edf20b4c9f1c606bce7a\",\"mode\":420,\"sha256\":\"b3b94e736e161eda8f8675cc1fe7d6bea6525988fd44a4279e2ae2fe72c9e73f\"},\"tests/linux_reference/clock_mult_shift_locked/arch/x86/include/asm/div64.h\":{\"bytes\":3113,\"git_blob\":\"8a2d343f977ec788f29104b1fa76c7f3b7576e47\",\"mode\":420,\"sha256\":\"db53b75a92cb42107f5e7e98fabd6bff05a04720ad110755facaad5eac34a7fb\"},\"tests/linux_reference/clock_mult_shift_locked/include/asm-generic/div64.h\":{\"bytes\":6173,\"git_blob\":\"25e7b4b58dcf55a395b9db72e01f2cd220da58a0\",\"mode\":420,\"sha256\":\"288acb881f07893b78dde25bd9df2185db53442a38dc42de4ece20e34a7ccdb9\"},\"tests/linux_reference/jiffies64_locked/include/linux/jiffies.h\":{\"bytes\":21834,\"git_blob\":\"bbd57061802cd090ee65a1458cda4dbf82058c90\",\"mode\":420,\"sha256\":\"71daf643d8911ef1e9eddd08deef497055a75699905336c59d59c77e2f27a650\"},\"tests/linux_reference/jiffies_units_locked/kernel/time/timeconst.bc\":{\"bytes\":3093,\"git_blob\":\"7ed0e0fb583137f7137f803e4003ccd5a00ec73c\",\"mode\":420,\"sha256\":\"f27a270da894e3019711dda7e44730537db01e94f4838ad56a5cfe6a9ea88000\"},\"tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h\":{\"bytes\":321,\"git_blob\":\"5d72c84588388793d0d54a21b8252c48af3347d6\",\"mode\":420,\"sha256\":\"8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43\"},\"tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h\":{\"bytes\":1466,\"git_blob\":\"90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0\",\"mode\":420,\"sha256\":\"58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b\"},\"tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h\":{\"bytes\":863,\"git_blob\":\"a248545f1e18ca3919a3971fa2df23ec09194807\",\"mode\":420,\"sha256\":\"6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a\"},\"tests/linux_reference/ktime_units_locked/include/linux/types.h\":{\"bytes\":7039,\"git_blob\":\"53e0adca4b9fb516e5b7bbcaadeced855fa567b2\",\"mode\":420,\"sha256\":\"d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6\"},\"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h\":{\"bytes\":1107,\"git_blob\":\"fadb3f857f2855db40dca88333d977e6a51b4c11\",\"mode\":420,\"sha256\":\"fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6\"},\"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h\":{\"bytes\":879,\"git_blob\":\"1ed06964257c384b9a8cb0df90a650d043f8f232\",\"mode\":420,\"sha256\":\"faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc\"},\"tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h\":{\"bytes\":2035,\"git_blob\":\"48b933938877d95d6c2a412ed2d7b2e62ace2797\",\"mode\":420,\"sha256\":\"f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd\"},\"tests/linux_reference/ktime_units_locked/include/vdso/time64.h\":{\"bytes\":426,\"git_blob\":\"b40cfa2aa33c8dea1aa431cdf7af97ab45b7f9fb\",\"mode\":420,\"sha256\":\"7bea2fb74771207f25d0d7659867388c65b74479e0aa7903c4ad0c7e8fac5834\"},\"tests/linux_reference/nsecs_jiffies_locked/include/linux/math.h\":{\"bytes\":6091,\"git_blob\":\"1e8fb3efbc8ce9099e11f43db6ff3088f1570e46\",\"mode\":420,\"sha256\":\"e0437f2850ef21b25d7f574830d2213cfc97441883624577d7bf1fd7e61adcf1\"},\"tests/linux_reference/nsecs_jiffies_locked/include/linux/math64.h\":{\"bytes\":11555,\"git_blob\":\"99189410d4bb73dd8ecaf63f998b87ca47d31506\",\"mode\":420,\"sha256\":\"818050b99681457e791033837830400271ac98e4b88b6fc119c60c17843ae4f4\"},\"tests/linux_reference/nsecs_jiffies_locked/include/vdso/math64.h\":{\"bytes\":1325,\"git_blob\":\"22ae212f8b28fe0323d3e5b707c09d516a282b83\",\"mode\":420,\"sha256\":\"3fb06f1564244c3ab205abe547072fb4204ad6252a59cc4c2dfd8050fd9bdb75\"},\"tests/linux_reference/time64_locked/kernel/time/time.c\":{\"bytes\":27895,\"git_blob\":\"079ab34f61db66f9c71eb1ac59c7ee54f40d2839\",\"mode\":420,\"sha256\":\"ebeaf97b1314be4bcc8c9f8e1f6755e5992317e74139d5f7c14d94313ea41b3e\"},\"tests/test_linux_jiffies64_to_units_hz_native_cases.py\":{\"bytes\":31925,\"git_blob\":\"ef828f7cbdf8922cf96a5063434c6f7ce8abbc3c\",\"mode\":420,\"sha256\":\"a877813955f5a74cb713aba911a951333032f67e6b1e4c327e96d905c0af4072\"},\"tests/test_linux_jiffies64_to_units_hz_v1.py\":{\"bytes\":54436,\"git_blob\":\"064fd75c757fb24319caf51a965ee28cc3314c8d\",\"mode\":420,\"sha256\":\"3b953944880e1be20e9a97e2b40274f858047dadcee64f7b8b04fc7dca189a03\"},\"tools/author_linux_jiffies64_to_units_hz_v1.py\":{\"bytes\":38514,\"git_blob\":\"7a867c69c7ed1e83227aa244c14ce313ece79ce9\",\"mode\":420,\"sha256\":\"51cc8766c58af908985756cffd3bbf2fe8b2276d8b61ea54ac6b62b4f53a9b0f\"}}")
UNITS_ENTRY_PINS = json.loads("{\"compatibility/hia-link-disjoint-toolchain-lock.json\":{\"bytes\":4436,\"git_blob\":\"a4b8a2a59ba99c11187cd93c8b0ca402088cd28f\",\"mode\":420,\"sha256\":\"c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04\"},\"compatibility/native-linux-jiffies64-to-units-hz-v1-abi.json\":{\"bytes\":4077,\"git_blob\":\"c6aa0d4d3e21e50fb8cf5e637c416cb85296c298\",\"mode\":420,\"sha256\":\"4fcbc1897f52a617a16da5d55c9c14d2e510128ba2e033f57a9f73220058fb9e\"},\"compatibility/native-linux-jiffies64-to-units-hz-v1-linux-source-lock.json\":{\"bytes\":10596,\"git_blob\":\"2487e0061669826d62dd63ae741a8ca20f99b7b4\",\"mode\":420,\"sha256\":\"3313adf3369f85e2dfb287b52a2d7df0cd42b6b1537edd7b32da5010fa7f1459\"},\"src/linux_jiffies64_to_units_hz_v1.hepta\":{\"bytes\":9160,\"git_blob\":\"1de5eafa37dec2cf0e469acf5f3150604cfda6a1\",\"mode\":420,\"sha256\":\"4e0571b7efb44eb63faad5714f4bac1d2152df4ea6d75ae08b69127dd6915a85\"},\"tests/fixtures/linux_jiffies64_to_units_hz_v1/linux_nsecs_to_jiffies_hz_v1.hepta.txt\":{\"bytes\":7695,\"git_blob\":\"175bb2f1694e7dce36b582fe8af4c7af4624592a\",\"mode\":420,\"sha256\":\"1fe3eb582a0ab99f56568d0a1141a1bc0d8dc02d6e560fcd7b59830620c3af0b\"},\"tests/fixtures/linux_jiffies64_to_units_hz_v1/linux_nsecs_to_jiffies_hz_v1_text.py.txt\":{\"bytes\":18136,\"git_blob\":\"feaafa1aa086ab9d6e1b30bd8d23f2ac5491bf88\",\"mode\":420,\"sha256\":\"b9cee71b74c326a4dd3e44921e0fec55bcb12bd8b8281ecde86e23c8b855cc6a\"},\"tests/fixtures/linux_jiffies64_to_units_hz_v1/literal_goldens.py.txt\":{\"bytes\":2814,\"git_blob\":\"c800f209829e9c1f1ae20ead4058c63adba9de27\",\"mode\":420,\"sha256\":\"6a70b73ab6cc5b8ba63f25d79d0e1d3c716a0691958483265ae8102cefc4bd1c\"},\"tests/linux_jiffies64_to_units_hz_v1_cases.py\":{\"bytes\":3454,\"git_blob\":\"a1b7c34055baf3e6be00cd46a717cb78d6757913\",\"mode\":420,\"sha256\":\"8b9a35986d1227cf82fea22ffee1b3d57adc767f28ecac1a29e73ff32b21c248\"},\"tests/linux_jiffies64_to_units_hz_v1_reference.py\":{\"bytes\":2111,\"git_blob\":\"0270c3a66e604611a83182090260608697c0c9aa\",\"mode\":420,\"sha256\":\"fcd474f70022a0d85d2e2a969befdbd80437421ca9b83b025cb6f690536eba23\"},\"tests/linux_jiffies64_to_units_hz_v1_text.py\":{\"bytes\":19108,\"git_blob\":\"42a0088ad9f8fa7f2ed2edf20b4c9f1c606bce7a\",\"mode\":420,\"sha256\":\"b3b94e736e161eda8f8675cc1fe7d6bea6525988fd44a4279e2ae2fe72c9e73f\"},\"tests/linux_reference/clock_mult_shift_locked/arch/x86/include/asm/div64.h\":{\"bytes\":3113,\"git_blob\":\"8a2d343f977ec788f29104b1fa76c7f3b7576e47\",\"mode\":420,\"sha256\":\"db53b75a92cb42107f5e7e98fabd6bff05a04720ad110755facaad5eac34a7fb\"},\"tests/linux_reference/clock_mult_shift_locked/include/asm-generic/div64.h\":{\"bytes\":6173,\"git_blob\":\"25e7b4b58dcf55a395b9db72e01f2cd220da58a0\",\"mode\":420,\"sha256\":\"288acb881f07893b78dde25bd9df2185db53442a38dc42de4ece20e34a7ccdb9\"},\"tests/linux_reference/jiffies64_locked/include/linux/jiffies.h\":{\"bytes\":21834,\"git_blob\":\"bbd57061802cd090ee65a1458cda4dbf82058c90\",\"mode\":420,\"sha256\":\"71daf643d8911ef1e9eddd08deef497055a75699905336c59d59c77e2f27a650\"},\"tests/linux_reference/jiffies_units_locked/kernel/time/timeconst.bc\":{\"bytes\":3093,\"git_blob\":\"7ed0e0fb583137f7137f803e4003ccd5a00ec73c\",\"mode\":420,\"sha256\":\"f27a270da894e3019711dda7e44730537db01e94f4838ad56a5cfe6a9ea88000\"},\"tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h\":{\"bytes\":321,\"git_blob\":\"5d72c84588388793d0d54a21b8252c48af3347d6\",\"mode\":420,\"sha256\":\"8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43\"},\"tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h\":{\"bytes\":1466,\"git_blob\":\"90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0\",\"mode\":420,\"sha256\":\"58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b\"},\"tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h\":{\"bytes\":863,\"git_blob\":\"a248545f1e18ca3919a3971fa2df23ec09194807\",\"mode\":420,\"sha256\":\"6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a\"},\"tests/linux_reference/ktime_units_locked/include/linux/types.h\":{\"bytes\":7039,\"git_blob\":\"53e0adca4b9fb516e5b7bbcaadeced855fa567b2\",\"mode\":420,\"sha256\":\"d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6\"},\"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h\":{\"bytes\":1107,\"git_blob\":\"fadb3f857f2855db40dca88333d977e6a51b4c11\",\"mode\":420,\"sha256\":\"fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6\"},\"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h\":{\"bytes\":879,\"git_blob\":\"1ed06964257c384b9a8cb0df90a650d043f8f232\",\"mode\":420,\"sha256\":\"faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc\"},\"tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h\":{\"bytes\":2035,\"git_blob\":\"48b933938877d95d6c2a412ed2d7b2e62ace2797\",\"mode\":420,\"sha256\":\"f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd\"},\"tests/linux_reference/ktime_units_locked/include/vdso/time64.h\":{\"bytes\":426,\"git_blob\":\"b40cfa2aa33c8dea1aa431cdf7af97ab45b7f9fb\",\"mode\":420,\"sha256\":\"7bea2fb74771207f25d0d7659867388c65b74479e0aa7903c4ad0c7e8fac5834\"},\"tests/linux_reference/nsecs_jiffies_locked/include/linux/math.h\":{\"bytes\":6091,\"git_blob\":\"1e8fb3efbc8ce9099e11f43db6ff3088f1570e46\",\"mode\":420,\"sha256\":\"e0437f2850ef21b25d7f574830d2213cfc97441883624577d7bf1fd7e61adcf1\"},\"tests/linux_reference/nsecs_jiffies_locked/include/linux/math64.h\":{\"bytes\":11555,\"git_blob\":\"99189410d4bb73dd8ecaf63f998b87ca47d31506\",\"mode\":420,\"sha256\":\"818050b99681457e791033837830400271ac98e4b88b6fc119c60c17843ae4f4\"},\"tests/linux_reference/nsecs_jiffies_locked/include/vdso/math64.h\":{\"bytes\":1325,\"git_blob\":\"22ae212f8b28fe0323d3e5b707c09d516a282b83\",\"mode\":420,\"sha256\":\"3fb06f1564244c3ab205abe547072fb4204ad6252a59cc4c2dfd8050fd9bdb75\"},\"tests/linux_reference/time64_locked/kernel/time/time.c\":{\"bytes\":27895,\"git_blob\":\"079ab34f61db66f9c71eb1ac59c7ee54f40d2839\",\"mode\":420,\"sha256\":\"ebeaf97b1314be4bcc8c9f8e1f6755e5992317e74139d5f7c14d94313ea41b3e\"},\"tests/test_linux_jiffies64_to_units_hz_v1.py\":{\"bytes\":54436,\"git_blob\":\"064fd75c757fb24319caf51a965ee28cc3314c8d\",\"mode\":420,\"sha256\":\"3b953944880e1be20e9a97e2b40274f858047dadcee64f7b8b04fc7dca189a03\"},\"tools/author_linux_jiffies64_to_units_hz_v1.py\":{\"bytes\":38514,\"git_blob\":\"7a867c69c7ed1e83227aa244c14ce313ece79ce9\",\"mode\":420,\"sha256\":\"51cc8766c58af908985756cffd3bbf2fe8b2276d8b61ea54ac6b62b4f53a9b0f\"}}")
UNITS_CURRENT_FILES = json.loads("{\"tests/linux_time64_native.py\":{\"bytes\":52853,\"sha256\":\"ab32a4f41a1607384bc49bb60e73b7b92a9602eafa53c2c38f539c56c469e138\",\"git_blob\":\"264d5a949a17af1871b7e170bdc6bec43ea4ed3f\",\"mode\":420},\"tools/run_linux_ktime_leaf_checks.py\":{\"bytes\":89775,\"sha256\":\"b693e7e6a06da3630dcddab2cfa8c50c5438263078959108e6732770c6e0a498\",\"git_blob\":\"07dfc489e3992ea0a267e1e7053fad1571e5eeec\",\"mode\":420},\"tools/linux_time64_native.mk\":{\"bytes\":13734,\"sha256\":\"bf808c4c68cca9e892622004eae98fe4f84c3942e5c0aaa2e9f5d85f6df1e93b\",\"git_blob\":\"35f18772c2283ff8fdc3bbeadc685c20d66cd659\",\"mode\":420},\".github/workflows/native-linux-time64-values-v1.yml\":{\"bytes\":15175,\"sha256\":\"778961b01e7baf3b2e418da95cba60f66646167846b1b92d1fc3950475a253c9\",\"git_blob\":\"21d7f50e885fbe9ce042a6f3db03633f5e2561b3\",\"mode\":420},\"docs/native-linux-jiffies64-to-units-hz-native-integration.md\":{\"bytes\":6904,\"sha256\":\"5f541cf4134e110fc380ba3c79c8afc091a7c7466b063b1e682e883fe3ead024\",\"git_blob\":\"0e56efd8698beb3240a8065bc32c45a09eee0e73\",\"mode\":420}}")
UNITS_CONTROL_PARENT_PIN = json.loads("{\"bytes\":806910,\"sha256\":\"c69df17d79421701b6d09195c658d0383d7696aaed0e092b5007eeba7f890cd7\",\"git_blob\":\"07146be810f5392c205ccf50a3a5f689addd4e99\",\"mode\":420}")
UNITS_LAUNCHER_PARENT_PIN = json.loads("{\"bytes\":83208,\"git_blob\":\"069906751ead2313303f0f7aa0b102e2b3920b5b\",\"mode\":420,\"sha256\":\"26d68d8d0235281e18b468068d409bf5b02f76ad0d450c76b7d0389ed334ad4f\"}")
UNITS_PRIOR_METHOD_EDITS = json.loads("[{\"label\":\"historical complete-control inverse uses exact full units parent\",\"old\":\"    def test_nsecs_full_inverse_and_all_prior_methods(self):\\n        parent = (ROOT / NSECS_CONTROL_PARENT).read_text()\\n        self.assertEqual(static.git_blob(parent.encode()), NSECS_CONTROL_PARENT_GIT)\\n        current = Path(__file__).read_text()\\n        prior, actual = nsecs_prior_methods(parent), nsecs_prior_methods(current)\\n        self.assertEqual(set(prior), set(actual))\\n        self.assertEqual(sum(prior[key] == actual[key] for key in prior),\\n                         NSECS_PRIOR_METHOD_COUNT - len(NSECS_PRIOR_METHOD_EDITS))\\n        for edit in reversed(NSECS_PRIOR_METHOD_EDITS):\\n            self.assertEqual(current.count(edit[\\\"new\\\"]), 1)\\n            current = current.replace(edit[\\\"new\\\"], edit[\\\"old\\\"], 1)\\n        self.assertEqual(nsecs_prior_methods(current), prior)\\n        current = Path(__file__).read_text()\\n        start = current.index(NSECS_BLOCK_START)\\n        end = current.index(NSECS_BLOCK_END, start) + len(NSECS_BLOCK_END)\\n        restored = current[:start] + current[end:]\\n        for edit in reversed(NSECS_OUTSIDE_EDITS):\\n            self.assertEqual(restored.count(edit[\\\"new\\\"]), edit.get(\\\"count\\\", 1))\\n            restored = restored.replace(edit[\\\"new\\\"], edit[\\\"old\\\"])\\n        self.assertEqual(restored, parent)\\n        self.assertEqual(static.git_blob(self.ancestor.encode()), NSECS_PARENT_NATIVE_GIT)\\n        for edit in NSECS_NATIVE_EDITS:\\n            with self.assertRaises(AssertionError):\\n                restore_nsecs_text(self.current.replace(edit[\\\"new\\\"], edit[\\\"new\\\"] + \\\" \\\", 1),\\n                                   NSECS_NATIVE_EDITS, NSECS_NATIVE_GIT, NSECS_PARENT_NATIVE_GIT)\\n        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])\\n\",\"new\":\"    def test_nsecs_full_inverse_and_all_prior_methods(self):\\n        parent = (ROOT / NSECS_CONTROL_PARENT).read_text()\\n        self.assertEqual(static.git_blob(parent.encode()), NSECS_CONTROL_PARENT_GIT)\\n        current = restore_units_control_text(Path(__file__).read_text())\\n        prior, actual = nsecs_prior_methods(parent), nsecs_prior_methods(current)\\n        self.assertEqual(set(prior), set(actual))\\n        self.assertEqual(sum(prior[key] == actual[key] for key in prior),\\n                         NSECS_PRIOR_METHOD_COUNT - len(NSECS_PRIOR_METHOD_EDITS))\\n        for edit in reversed(NSECS_PRIOR_METHOD_EDITS):\\n            self.assertEqual(current.count(edit[\\\"new\\\"]), 1)\\n            current = current.replace(edit[\\\"new\\\"], edit[\\\"old\\\"], 1)\\n        self.assertEqual(nsecs_prior_methods(current), prior)\\n        current = restore_units_control_text(Path(__file__).read_text())\\n        start = current.index(NSECS_BLOCK_START)\\n        end = current.index(NSECS_BLOCK_END, start) + len(NSECS_BLOCK_END)\\n        restored = current[:start] + current[end:]\\n        for edit in reversed(NSECS_OUTSIDE_EDITS):\\n            self.assertEqual(restored.count(edit[\\\"new\\\"]), edit.get(\\\"count\\\", 1))\\n            restored = restored.replace(edit[\\\"new\\\"], edit[\\\"old\\\"])\\n        self.assertEqual(restored, parent)\\n        self.assertEqual(static.git_blob(self.ancestor.encode()), NSECS_PARENT_NATIVE_GIT)\\n        for edit in NSECS_NATIVE_EDITS:\\n            with self.assertRaises(AssertionError):\\n                restore_nsecs_text(self.current.replace(edit[\\\"new\\\"], edit[\\\"new\\\"] + \\\" \\\", 1),\\n                                   NSECS_NATIVE_EDITS, NSECS_NATIVE_GIT, NSECS_PARENT_NATIVE_GIT)\\n        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])\\n\",\"count\":1,\"position\":763887},{\"label\":\"historical nsecs launcher uses complete exact units inverse before its unchanged assertions\",\"old\":\"    def test_actual_nsecs_launcher_branch_collects_six_original_lists(self):\\n        current = (ROOT / CYC_LAUNCHER).read_text()\\n        parent = restore_nsecs_text(current, NSECS_LAUNCHER_EDITS,\\n                                     NSECS_LAUNCHER_GIT, NSECS_PARENT_LAUNCHER_GIT)\\n        self.assertEqual(parent, (ROOT / NSECS_LAUNCHER_PARENT).read_text())\\n        old, new = literal_assignment(parent,\\\"COMPONENTS\\\"), literal_assignment(current,\\\"COMPONENTS\\\")\\n        self.assertEqual({name:new[name] for name in old}, old)\\n        self.assertEqual(set(new)-set(old), {NSECS_COMPONENT})\\n        config = new[NSECS_COMPONENT]\\n        self.assertEqual(config[\\\"tests\\\"], [\\n            [\\\"tests/test_linux_nsecs_to_jiffies_hz_v1.py\\\",\\\"NsecsToJiffiesHzControls\\\",21]])\\n        self.assertEqual((config[\\\"expected_tests\\\"],config[\\\"expected_vectors\\\"]),(21,14828))\\n        self.assertIsNone(config[\\\"evidence_env\\\"])\\n        self.assertEqual(config[\\\"evidence_kind\\\"],\\\"nsecs_jiffies_globals\\\")\\n        self.assertEqual(config[\\\"source_commit\\\"],\\\"19b550485241f2966ebacbd75d9573d58379bf5e\\\")\\n        self.assertEqual(set(config[\\\"input_paths\\\"]),set(NSECS_ENTRY_PINS))\\n        old_pins,new_pins=literal_assignment(parent,\\\"SOURCE_PIN_TABLE\\\"),literal_assignment(current,\\\"SOURCE_PIN_TABLE\\\")\\n        self.assertEqual({name:new_pins[name] for name in old_pins},old_pins)\\n        self.assertEqual(new_pins,old_pins | NSECS_ENTRY_PINS)\\n        self.assertEqual(len(new_pins),NSECS_LAUNCHER_TOTAL_PINS)\\n        self.assertEqual(sum(row[\\\"expected_tests\\\"] for row in new.values()),NSECS_LAUNCHER_TOTAL_TESTS)\\n        self.assertEqual(sum(row[\\\"expected_vectors\\\"] for row in new.values()),NSECS_LAUNCHER_TOTAL_VECTORS)\\n        for node in ast.parse(parent).body:\\n            if isinstance(node,ast.FunctionDef) and node.name != \\\"run_controls\\\":\\n                self.assertEqual(complete_block(current,node.name),complete_block(parent,node.name))\\n        body=complete_block(current,\\\"run_controls\\\")\\n        for edit in reversed(NSECS_LAUNCHER_EDITS):\\n            if edit[\\\"new\\\"] in body:\\n                body=body.replace(edit[\\\"new\\\"],edit[\\\"old\\\"],1)\\n        self.assertEqual(body,complete_block(parent,\\\"run_controls\\\"))\\n        collector=ast.parse(complete_block(current,\\\"nsecs_jiffies_evidence\\\")).body[0]\\n        namespace={}\\n        exec(compile(ast.Module(body=[collector],type_ignores=[]),\\n                     \\\"nsecs-original-list-collection.pure-control\\\",\\\"exec\\\"),namespace)\\n        wide=[{\\\"word\\\":(1<<64)-1,\\\"full_hex\\\":\\\"feffffffffffffff\\\"}]\\n        keys=(\\\"CORPUS_OBSERVATIONS\\\",\\\"GOLDEN_OBSERVATIONS\\\",\\\"MUTANT_OBSERVATIONS\\\",\\n              \\\"DIVIDER_OBSERVATIONS\\\",\\\"PROPERTY_OBSERVATIONS\\\",\\\"PARSER_OBSERVATIONS\\\")\\n        model={key:copy.deepcopy(wide) for key in keys}\\n        spaces={config[\\\"tests\\\"][-1][0]:model}\\n        class OriginalCounter:\\n            COUNTERS={\\\"calls\\\":15698,\\\"returns\\\":15695,\\\"instructions\\\":(1<<64)-1}\\n        vectors,evidence,counters=namespace[\\\"nsecs_jiffies_evidence\\\"](spaces,config,OriginalCounter)\\n        self.assertIs(vectors,model[\\\"CORPUS_OBSERVATIONS\\\"])\\n        for key,original in ((\\\"goldens\\\",\\\"GOLDEN_OBSERVATIONS\\\"),(\\\"mutants\\\",\\\"MUTANT_OBSERVATIONS\\\"),\\n                             (\\\"divider\\\",\\\"DIVIDER_OBSERVATIONS\\\"),(\\\"properties\\\",\\\"PROPERTY_OBSERVATIONS\\\"),\\n                             (\\\"parser\\\",\\\"PARSER_OBSERVATIONS\\\")):\\n            self.assertIs(evidence[key],model[original])\\n        self.assertEqual(counters,OriginalCounter.COUNTERS)\\n        self.assertIsNot(counters,OriginalCounter.COUNTERS)\\n        self.assertEqual(model,{key:wide for key in keys})\\n\",\"new\":\"    def test_actual_nsecs_launcher_branch_collects_six_original_lists(self):\\n        current = restore_units_if_current((ROOT / CYC_LAUNCHER).read_text())\\n        parent = restore_nsecs_text(current, NSECS_LAUNCHER_EDITS,\\n                                     NSECS_LAUNCHER_GIT, NSECS_PARENT_LAUNCHER_GIT)\\n        self.assertEqual(parent, (ROOT / NSECS_LAUNCHER_PARENT).read_text())\\n        old, new = literal_assignment(parent,\\\"COMPONENTS\\\"), literal_assignment(current,\\\"COMPONENTS\\\")\\n        self.assertEqual({name:new[name] for name in old}, old)\\n        self.assertEqual(set(new)-set(old), {NSECS_COMPONENT})\\n        config = new[NSECS_COMPONENT]\\n        self.assertEqual(config[\\\"tests\\\"], [\\n            [\\\"tests/test_linux_nsecs_to_jiffies_hz_v1.py\\\",\\\"NsecsToJiffiesHzControls\\\",21]])\\n        self.assertEqual((config[\\\"expected_tests\\\"],config[\\\"expected_vectors\\\"]),(21,14828))\\n        self.assertIsNone(config[\\\"evidence_env\\\"])\\n        self.assertEqual(config[\\\"evidence_kind\\\"],\\\"nsecs_jiffies_globals\\\")\\n        self.assertEqual(config[\\\"source_commit\\\"],\\\"19b550485241f2966ebacbd75d9573d58379bf5e\\\")\\n        self.assertEqual(set(config[\\\"input_paths\\\"]),set(NSECS_ENTRY_PINS))\\n        old_pins,new_pins=literal_assignment(parent,\\\"SOURCE_PIN_TABLE\\\"),literal_assignment(current,\\\"SOURCE_PIN_TABLE\\\")\\n        self.assertEqual({name:new_pins[name] for name in old_pins},old_pins)\\n        self.assertEqual(new_pins,old_pins | NSECS_ENTRY_PINS)\\n        self.assertEqual(len(new_pins),NSECS_LAUNCHER_TOTAL_PINS)\\n        self.assertEqual(sum(row[\\\"expected_tests\\\"] for row in new.values()),NSECS_LAUNCHER_TOTAL_TESTS)\\n        self.assertEqual(sum(row[\\\"expected_vectors\\\"] for row in new.values()),NSECS_LAUNCHER_TOTAL_VECTORS)\\n        for node in ast.parse(parent).body:\\n            if isinstance(node,ast.FunctionDef) and node.name != \\\"run_controls\\\":\\n                self.assertEqual(complete_block(current,node.name),complete_block(parent,node.name))\\n        body=complete_block(current,\\\"run_controls\\\")\\n        for edit in reversed(NSECS_LAUNCHER_EDITS):\\n            if edit[\\\"new\\\"] in body:\\n                body=body.replace(edit[\\\"new\\\"],edit[\\\"old\\\"],1)\\n        self.assertEqual(body,complete_block(parent,\\\"run_controls\\\"))\\n        collector=ast.parse(complete_block(current,\\\"nsecs_jiffies_evidence\\\")).body[0]\\n        namespace={}\\n        exec(compile(ast.Module(body=[collector],type_ignores=[]),\\n                     \\\"nsecs-original-list-collection.pure-control\\\",\\\"exec\\\"),namespace)\\n        wide=[{\\\"word\\\":(1<<64)-1,\\\"full_hex\\\":\\\"feffffffffffffff\\\"}]\\n        keys=(\\\"CORPUS_OBSERVATIONS\\\",\\\"GOLDEN_OBSERVATIONS\\\",\\\"MUTANT_OBSERVATIONS\\\",\\n              \\\"DIVIDER_OBSERVATIONS\\\",\\\"PROPERTY_OBSERVATIONS\\\",\\\"PARSER_OBSERVATIONS\\\")\\n        model={key:copy.deepcopy(wide) for key in keys}\\n        spaces={config[\\\"tests\\\"][-1][0]:model}\\n        class OriginalCounter:\\n            COUNTERS={\\\"calls\\\":15698,\\\"returns\\\":15695,\\\"instructions\\\":(1<<64)-1}\\n        vectors,evidence,counters=namespace[\\\"nsecs_jiffies_evidence\\\"](spaces,config,OriginalCounter)\\n        self.assertIs(vectors,model[\\\"CORPUS_OBSERVATIONS\\\"])\\n        for key,original in ((\\\"goldens\\\",\\\"GOLDEN_OBSERVATIONS\\\"),(\\\"mutants\\\",\\\"MUTANT_OBSERVATIONS\\\"),\\n                             (\\\"divider\\\",\\\"DIVIDER_OBSERVATIONS\\\"),(\\\"properties\\\",\\\"PROPERTY_OBSERVATIONS\\\"),\\n                             (\\\"parser\\\",\\\"PARSER_OBSERVATIONS\\\")):\\n            self.assertIs(evidence[key],model[original])\\n        self.assertEqual(counters,OriginalCounter.COUNTERS)\\n        self.assertIsNot(counters,OriginalCounter.COUNTERS)\\n        self.assertEqual(model,{key:wide for key in keys})\\n\",\"count\":1,\"position\":777080},{\"label\":\"historical nsecs CI uses exact whole Make/workflow parents\",\"old\":\"    def test_actual_nsecs_make_workflow_inverse_and_all_trigger_paths(self):\\n        make=(ROOT/\\\"tools/linux_time64_native.mk\\\").read_text()\\n        workflow=(ROOT/\\\".github/workflows/native-linux-time64-values-v1.yml\\\").read_text()\\n        previous_make=restore_limits_text(make,NSECS_MAKE_EDITS,NSECS_MAKE_GIT,NSECS_PARENT_MAKE_GIT)\\n        previous_workflow=restore_limits_text(workflow,NSECS_WORKFLOW_EDITS,NSECS_WORKFLOW_GIT,NSECS_PARENT_WORKFLOW_GIT)\\n        recipe=('test-linux-time64-nsecs_to_jiffies_hz-source:\\\\n'\\n                '\\\\t$(call time64_alias_logged,nsecs-to-jiffies-hz-source,tools/run_linux_ktime_leaf_checks.py'\\n                ' --component nsecs_to_jiffies_hz --output \\\"$(TIME64_NATIVE_WORK)/nsecs-to-jiffies-hz-source\\\")\\\\n')\\n        self.assertEqual(make.count(recipe),1)\\n        self.assertEqual(make[make.index(\\\"build-linux-time64-native:\\\\n\\\"):],\\n                         previous_make[previous_make.index(\\\"build-linux-time64-native:\\\\n\\\"):])\\n        self.assertEqual(make[make.index(\\\"define time64_alias_logged\\\\n\\\"):make.index(\\\"\\\\nendef\\\")],\\n                         previous_make[previous_make.index(\\\"define time64_alias_logged\\\\n\\\"):previous_make.index(\\\"\\\\nendef\\\")])\\n        additions=set(NSECS_WORKFLOW_PATH_ADDITIONS)\\n        for event in (\\\"push\\\",\\\"pull_request\\\"):\\n            current=clock_workflow_patterns(workflow,event)\\n            before=clock_workflow_patterns(previous_workflow,event)\\n            self.assertEqual([name for name in current if name not in additions],before)\\n            self.assertTrue(additions<=set(current))\\n            for relative in {path.relative_to(ROOT).as_posix() for path in nsecs_inputs()}:\\n                self.assertTrue(any(github_path_pattern(relative,pattern) for pattern in current),\\n                                (event,relative))\\n        self.assertEqual(workflow.count(\\\", nsecs_to_jiffies_hz]\\\"),1)\\n        self.assertEqual(workflow[workflow.index(\\\"\\\\npermissions:\\\\n\\\"):].replace(\\n            \\\", nsecs_to_jiffies_hz]\\\",\\\"]\\\",1),previous_workflow[previous_workflow.index(\\\"\\\\npermissions:\\\\n\\\"):])\\n        self.assertEqual(ACTUAL_EXECUTION_EVENTS,[])\\n\\n\",\"new\":\"    def test_actual_nsecs_make_workflow_inverse_and_all_trigger_paths(self):\\n        make=restore_units_if_current((ROOT/\\\"tools/linux_time64_native.mk\\\").read_text())\\n        workflow=restore_units_if_current((ROOT/\\\".github/workflows/native-linux-time64-values-v1.yml\\\").read_text())\\n        previous_make=restore_limits_text(make,NSECS_MAKE_EDITS,NSECS_MAKE_GIT,NSECS_PARENT_MAKE_GIT)\\n        previous_workflow=restore_limits_text(workflow,NSECS_WORKFLOW_EDITS,NSECS_WORKFLOW_GIT,NSECS_PARENT_WORKFLOW_GIT)\\n        recipe=('test-linux-time64-nsecs_to_jiffies_hz-source:\\\\n'\\n                '\\\\t$(call time64_alias_logged,nsecs-to-jiffies-hz-source,tools/run_linux_ktime_leaf_checks.py'\\n                ' --component nsecs_to_jiffies_hz --output \\\"$(TIME64_NATIVE_WORK)/nsecs-to-jiffies-hz-source\\\")\\\\n')\\n        self.assertEqual(make.count(recipe),1)\\n        self.assertEqual(make[make.index(\\\"build-linux-time64-native:\\\\n\\\"):],\\n                         previous_make[previous_make.index(\\\"build-linux-time64-native:\\\\n\\\"):])\\n        self.assertEqual(make[make.index(\\\"define time64_alias_logged\\\\n\\\"):make.index(\\\"\\\\nendef\\\")],\\n                         previous_make[previous_make.index(\\\"define time64_alias_logged\\\\n\\\"):previous_make.index(\\\"\\\\nendef\\\")])\\n        additions=set(NSECS_WORKFLOW_PATH_ADDITIONS)\\n        for event in (\\\"push\\\",\\\"pull_request\\\"):\\n            current=clock_workflow_patterns(workflow,event)\\n            before=clock_workflow_patterns(previous_workflow,event)\\n            self.assertEqual([name for name in current if name not in additions],before)\\n            self.assertTrue(additions<=set(current))\\n            for relative in {path.relative_to(ROOT).as_posix() for path in nsecs_inputs()}:\\n                self.assertTrue(any(github_path_pattern(relative,pattern) for pattern in current),\\n                                (event,relative))\\n        self.assertEqual(workflow.count(\\\", nsecs_to_jiffies_hz]\\\"),1)\\n        self.assertEqual(workflow[workflow.index(\\\"\\\\npermissions:\\\\n\\\"):].replace(\\n            \\\", nsecs_to_jiffies_hz]\\\",\\\"]\\\",1),previous_workflow[previous_workflow.index(\\\"\\\\npermissions:\\\\n\\\"):])\\n        self.assertEqual(ACTUAL_EXECUTION_EVENTS,[])\\n\\n\",\"count\":1,\"position\":782632}]")
UNITS_OUTSIDE_EDITS = json.loads("[\n  {\n    \"label\": \"current identity row CYC_CURRENT_FILES and full launcher/Make/workflow identities\",\n    \"old\": \"CYC_CURRENT_FILES = json.loads(r'''{\\n  \\\"tests/linux_time64_native.py\\\": {\\n    \\\"bytes\\\": 52435,\\n    \\\"git_blob\\\": \\\"37f22aa8a2dc3b56d7ab7691b0bf8def1c8d40c9\\\",\\n    \\\"mode\\\": 420,\\n    \\\"sha256\\\": \\\"9ea45cd65d69205c9e057d5ac19409b3463b85f806a38505062f204b6c9307f9\\\"\\n  },\\n  \\\"tools/run_linux_ktime_leaf_checks.py\\\": {\\n    \\\"bytes\\\": 83208,\\n    \\\"git_blob\\\": \\\"069906751ead2313303f0f7aa0b102e2b3920b5b\\\",\\n    \\\"mode\\\": 420,\\n    \\\"sha256\\\": \\\"26d68d8d0235281e18b468068d409bf5b02f76ad0d450c76b7d0389ed334ad4f\\\"\\n  },\\n  \\\"tools/linux_time64_native.mk\\\": {\\n    \\\"bytes\\\": 13447,\\n    \\\"git_blob\\\": \\\"1575be9e0a2d1ca170657e91e8566aecc46f97d8\\\",\\n    \\\"mode\\\": 420,\\n    \\\"sha256\\\": \\\"3266c14f7743b4591042800d90db9bafef401a10125df92ba2ac66c22c46201f\\\"\\n  },\\n  \\\".github/workflows/native-linux-time64-values-v1.yml\\\": {\\n    \\\"bytes\\\": 14630,\\n    \\\"git_blob\\\": \\\"204ada9b6fc44a1e996c2278c70b475b9e1b96a0\\\",\\n    \\\"mode\\\": 420,\\n    \\\"sha256\\\": \\\"2a1db9c5d724b4e6b9a397df40b482916da719aa6d1b1de33e7cfeb6aec4d627\\\"\\n  }\\n}''')\",\n    \"new\": \"CYC_CURRENT_FILES = json.loads(r'''{\\n  \\\"tests/linux_time64_native.py\\\": {\\n    \\\"bytes\\\": 52853,\\n    \\\"git_blob\\\": \\\"264d5a949a17af1871b7e170bdc6bec43ea4ed3f\\\",\\n    \\\"mode\\\": 420,\\n    \\\"sha256\\\": \\\"ab32a4f41a1607384bc49bb60e73b7b92a9602eafa53c2c38f539c56c469e138\\\"\\n  },\\n  \\\"tools/run_linux_ktime_leaf_checks.py\\\": {\\n    \\\"bytes\\\": 89775,\\n    \\\"git_blob\\\": \\\"07dfc489e3992ea0a267e1e7053fad1571e5eeec\\\",\\n    \\\"mode\\\": 420,\\n    \\\"sha256\\\": \\\"b693e7e6a06da3630dcddab2cfa8c50c5438263078959108e6732770c6e0a498\\\"\\n  },\\n  \\\"tools/linux_time64_native.mk\\\": {\\n    \\\"bytes\\\": 13734,\\n    \\\"git_blob\\\": \\\"35f18772c2283ff8fdc3bbeadc685c20d66cd659\\\",\\n    \\\"mode\\\": 420,\\n    \\\"sha256\\\": \\\"bf808c4c68cca9e892622004eae98fe4f84c3942e5c0aaa2e9f5d85f6df1e93b\\\"\\n  },\\n  \\\".github/workflows/native-linux-time64-values-v1.yml\\\": {\\n    \\\"bytes\\\": 15175,\\n    \\\"git_blob\\\": \\\"21d7f50e885fbe9ce042a6f3db03633f5e2561b3\\\",\\n    \\\"mode\\\": 420,\\n    \\\"sha256\\\": \\\"778961b01e7baf3b2e418da95cba60f66646167846b1b92d1fc3950475a253c9\\\"\\n  }\\n}''')\",\n    \"count\": 1,\n    \"position\": 268211\n  },\n  {\n    \"label\": \"current identity row MULT_CURRENT_FILES and full launcher/Make/workflow identities\",\n    \"old\": \"MULT_CURRENT_FILES = json.loads(r'''{\\n  \\\"tests/linux_time64_native.py\\\": {\\n    \\\"bytes\\\": 52435,\\n    \\\"git_blob\\\": \\\"37f22aa8a2dc3b56d7ab7691b0bf8def1c8d40c9\\\",\\n    \\\"mode\\\": 420,\\n    \\\"sha256\\\": \\\"9ea45cd65d69205c9e057d5ac19409b3463b85f806a38505062f204b6c9307f9\\\"\\n  },\\n  \\\"tools/run_linux_ktime_leaf_checks.py\\\": {\\n    \\\"bytes\\\": 83208,\\n    \\\"git_blob\\\": \\\"069906751ead2313303f0f7aa0b102e2b3920b5b\\\",\\n    \\\"mode\\\": 420,\\n    \\\"sha256\\\": \\\"26d68d8d0235281e18b468068d409bf5b02f76ad0d450c76b7d0389ed334ad4f\\\"\\n  },\\n  \\\"tools/linux_time64_native.mk\\\": {\\n    \\\"bytes\\\": 13447,\\n    \\\"git_blob\\\": \\\"1575be9e0a2d1ca170657e91e8566aecc46f97d8\\\",\\n    \\\"mode\\\": 420,\\n    \\\"sha256\\\": \\\"3266c14f7743b4591042800d90db9bafef401a10125df92ba2ac66c22c46201f\\\"\\n  },\\n  \\\".github/workflows/native-linux-time64-values-v1.yml\\\": {\\n    \\\"bytes\\\": 14630,\\n    \\\"git_blob\\\": \\\"204ada9b6fc44a1e996c2278c70b475b9e1b96a0\\\",\\n    \\\"mode\\\": 420,\\n    \\\"sha256\\\": \\\"2a1db9c5d724b4e6b9a397df40b482916da719aa6d1b1de33e7cfeb6aec4d627\\\"\\n  },\\n  \\\"tests/linux_clock_mult_shift_native_cases.py\\\": {\\n    \\\"bytes\\\": 6956,\\n    \\\"sha256\\\": \\\"3843d52490f0180a1f576a221abcd1f39f24152292fa50f527f9302a9cdfb043\\\",\\n    \\\"git_blob\\\": \\\"e93e3fcb2ca76543e2b88dd9e76d29cf96123da8\\\",\\n    \\\"mode\\\": 420\\n  },\\n  \\\"tests/test_linux_clock_mult_shift_native_cases.py\\\": {\\n    \\\"bytes\\\": 15759,\\n    \\\"sha256\\\": \\\"366573c991e0e07298784ba1c46cf6f228b785021b870d58b686ca3da2e3eeef\\\",\\n    \\\"git_blob\\\": \\\"8c89dbb1cdfd10fdb1663d0450840920fb907dcb\\\",\\n    \\\"mode\\\": 420\\n  },\\n  \\\"docs/native-linux-clock-mult-shift-v1-integration.md\\\": {\\n    \\\"bytes\\\": 7035,\\n    \\\"sha256\\\": \\\"7437e81957ec831b6721f93ff43c08a0e54e0caba3ff561e145d71f34ae2b288\\\",\\n    \\\"git_blob\\\": \\\"56ae197dad2e9da6ed0775f909535c38ae403714\\\",\\n    \\\"mode\\\": 420\\n  }\\n}''')\",\n    \"new\": \"MULT_CURRENT_FILES = json.loads(r'''{\\n  \\\"tests/linux_time64_native.py\\\": {\\n    \\\"bytes\\\": 52853,\\n    \\\"git_blob\\\": \\\"264d5a949a17af1871b7e170bdc6bec43ea4ed3f\\\",\\n    \\\"mode\\\": 420,\\n    \\\"sha256\\\": \\\"ab32a4f41a1607384bc49bb60e73b7b92a9602eafa53c2c38f539c56c469e138\\\"\\n  },\\n  \\\"tools/run_linux_ktime_leaf_checks.py\\\": {\\n    \\\"bytes\\\": 89775,\\n    \\\"git_blob\\\": \\\"07dfc489e3992ea0a267e1e7053fad1571e5eeec\\\",\\n    \\\"mode\\\": 420,\\n    \\\"sha256\\\": \\\"b693e7e6a06da3630dcddab2cfa8c50c5438263078959108e6732770c6e0a498\\\"\\n  },\\n  \\\"tools/linux_time64_native.mk\\\": {\\n    \\\"bytes\\\": 13734,\\n    \\\"git_blob\\\": \\\"35f18772c2283ff8fdc3bbeadc685c20d66cd659\\\",\\n    \\\"mode\\\": 420,\\n    \\\"sha256\\\": \\\"bf808c4c68cca9e892622004eae98fe4f84c3942e5c0aaa2e9f5d85f6df1e93b\\\"\\n  },\\n  \\\".github/workflows/native-linux-time64-values-v1.yml\\\": {\\n    \\\"bytes\\\": 15175,\\n    \\\"git_blob\\\": \\\"21d7f50e885fbe9ce042a6f3db03633f5e2561b3\\\",\\n    \\\"mode\\\": 420,\\n    \\\"sha256\\\": \\\"778961b01e7baf3b2e418da95cba60f66646167846b1b92d1fc3950475a253c9\\\"\\n  },\\n  \\\"tests/linux_clock_mult_shift_native_cases.py\\\": {\\n    \\\"bytes\\\": 6956,\\n    \\\"sha256\\\": \\\"3843d52490f0180a1f576a221abcd1f39f24152292fa50f527f9302a9cdfb043\\\",\\n    \\\"git_blob\\\": \\\"e93e3fcb2ca76543e2b88dd9e76d29cf96123da8\\\",\\n    \\\"mode\\\": 420\\n  },\\n  \\\"tests/test_linux_clock_mult_shift_native_cases.py\\\": {\\n    \\\"bytes\\\": 15759,\\n    \\\"sha256\\\": \\\"366573c991e0e07298784ba1c46cf6f228b785021b870d58b686ca3da2e3eeef\\\",\\n    \\\"git_blob\\\": \\\"8c89dbb1cdfd10fdb1663d0450840920fb907dcb\\\",\\n    \\\"mode\\\": 420\\n  },\\n  \\\"docs/native-linux-clock-mult-shift-v1-integration.md\\\": {\\n    \\\"bytes\\\": 7035,\\n    \\\"sha256\\\": \\\"7437e81957ec831b6721f93ff43c08a0e54e0caba3ff561e145d71f34ae2b288\\\",\\n    \\\"git_blob\\\": \\\"56ae197dad2e9da6ed0775f909535c38ae403714\\\",\\n    \\\"mode\\\": 420\\n  }\\n}''')\",\n    \"count\": 1,\n    \"position\": 384091\n  },\n  {\n    \"label\": \"current identity row LIMITS_CURRENT_FILES and full launcher/Make/workflow identities\",\n    \"old\": \"LIMITS_CURRENT_FILES = json.loads(r'''{\\n  \\\"tests/linux_time64_native.py\\\": {\\n    \\\"bytes\\\": 52435,\\n    \\\"git_blob\\\": \\\"37f22aa8a2dc3b56d7ab7691b0bf8def1c8d40c9\\\",\\n    \\\"mode\\\": 420,\\n    \\\"sha256\\\": \\\"9ea45cd65d69205c9e057d5ac19409b3463b85f806a38505062f204b6c9307f9\\\"\\n  },\\n  \\\"tools/run_linux_ktime_leaf_checks.py\\\": {\\n    \\\"bytes\\\": 83208,\\n    \\\"git_blob\\\": \\\"069906751ead2313303f0f7aa0b102e2b3920b5b\\\",\\n    \\\"mode\\\": 420,\\n    \\\"sha256\\\": \\\"26d68d8d0235281e18b468068d409bf5b02f76ad0d450c76b7d0389ed334ad4f\\\"\\n  },\\n  \\\"tools/linux_time64_native.mk\\\": {\\n    \\\"bytes\\\": 13447,\\n    \\\"git_blob\\\": \\\"1575be9e0a2d1ca170657e91e8566aecc46f97d8\\\",\\n    \\\"mode\\\": 420,\\n    \\\"sha256\\\": \\\"3266c14f7743b4591042800d90db9bafef401a10125df92ba2ac66c22c46201f\\\"\\n  },\\n  \\\".github/workflows/native-linux-time64-values-v1.yml\\\": {\\n    \\\"bytes\\\": 14630,\\n    \\\"git_blob\\\": \\\"204ada9b6fc44a1e996c2278c70b475b9e1b96a0\\\",\\n    \\\"mode\\\": 420,\\n    \\\"sha256\\\": \\\"2a1db9c5d724b4e6b9a397df40b482916da719aa6d1b1de33e7cfeb6aec4d627\\\"\\n  },\\n  \\\"docs/native-linux-clocksource-limits-v1-shared-integration.md\\\": {\\n    \\\"bytes\\\": 6504,\\n    \\\"sha256\\\": \\\"94399aa3fe3ec688e6a4da3b29ae41633cf7179e5e7a12955cc5d7dbb25371d9\\\",\\n    \\\"git_blob\\\": \\\"871bb3178864e9e55d4c10388d6757cb84af8b17\\\",\\n    \\\"mode\\\": 420\\n  },\\n  \\\"docs/native-linux-clocksource-limits-v1-native-integration.md\\\": {\\n    \\\"bytes\\\": 9710,\\n    \\\"git_blob\\\": \\\"b558fc24dc276cc9634396f2589115c37e6902a7\\\",\\n    \\\"mode\\\": 420,\\n    \\\"sha256\\\": \\\"252ad5a20de034934c44179b0d32e5c718a3daada6592fdcb58f5d42a64dc4a0\\\"\\n  },\\n  \\\"tests/linux_clocksource_limits_native_cases.py\\\": {\\n    \\\"bytes\\\": 7785,\\n    \\\"git_blob\\\": \\\"31d7b1aa89bf70e7b8d0393e1dfc988ed85adfff\\\",\\n    \\\"mode\\\": 420,\\n    \\\"sha256\\\": \\\"6e60507f77c0c7bf0d2f334f59b52ddc2c2f63ac8e0df3ff0011c0c516cb753d\\\"\\n  },\\n  \\\"tests/test_linux_clocksource_limits_native_cases.py\\\": {\\n    \\\"bytes\\\": 21416,\\n    \\\"git_blob\\\": \\\"72b2ba20d8a7bcf7dc8ea188c91c917a71819ef6\\\",\\n    \\\"mode\\\": 420,\\n    \\\"sha256\\\": \\\"a3cf9a9a5c48b3654ec1a217592cd5b40c0e8e995c0c244a6d10e0e91e5389b4\\\"\\n  }\\n}''')\",\n    \"new\": \"LIMITS_CURRENT_FILES = json.loads(r'''{\\n  \\\"tests/linux_time64_native.py\\\": {\\n    \\\"bytes\\\": 52853,\\n    \\\"git_blob\\\": \\\"264d5a949a17af1871b7e170bdc6bec43ea4ed3f\\\",\\n    \\\"mode\\\": 420,\\n    \\\"sha256\\\": \\\"ab32a4f41a1607384bc49bb60e73b7b92a9602eafa53c2c38f539c56c469e138\\\"\\n  },\\n  \\\"tools/run_linux_ktime_leaf_checks.py\\\": {\\n    \\\"bytes\\\": 89775,\\n    \\\"git_blob\\\": \\\"07dfc489e3992ea0a267e1e7053fad1571e5eeec\\\",\\n    \\\"mode\\\": 420,\\n    \\\"sha256\\\": \\\"b693e7e6a06da3630dcddab2cfa8c50c5438263078959108e6732770c6e0a498\\\"\\n  },\\n  \\\"tools/linux_time64_native.mk\\\": {\\n    \\\"bytes\\\": 13734,\\n    \\\"git_blob\\\": \\\"35f18772c2283ff8fdc3bbeadc685c20d66cd659\\\",\\n    \\\"mode\\\": 420,\\n    \\\"sha256\\\": \\\"bf808c4c68cca9e892622004eae98fe4f84c3942e5c0aaa2e9f5d85f6df1e93b\\\"\\n  },\\n  \\\".github/workflows/native-linux-time64-values-v1.yml\\\": {\\n    \\\"bytes\\\": 15175,\\n    \\\"git_blob\\\": \\\"21d7f50e885fbe9ce042a6f3db03633f5e2561b3\\\",\\n    \\\"mode\\\": 420,\\n    \\\"sha256\\\": \\\"778961b01e7baf3b2e418da95cba60f66646167846b1b92d1fc3950475a253c9\\\"\\n  },\\n  \\\"docs/native-linux-clocksource-limits-v1-shared-integration.md\\\": {\\n    \\\"bytes\\\": 6504,\\n    \\\"sha256\\\": \\\"94399aa3fe3ec688e6a4da3b29ae41633cf7179e5e7a12955cc5d7dbb25371d9\\\",\\n    \\\"git_blob\\\": \\\"871bb3178864e9e55d4c10388d6757cb84af8b17\\\",\\n    \\\"mode\\\": 420\\n  },\\n  \\\"docs/native-linux-clocksource-limits-v1-native-integration.md\\\": {\\n    \\\"bytes\\\": 9710,\\n    \\\"git_blob\\\": \\\"b558fc24dc276cc9634396f2589115c37e6902a7\\\",\\n    \\\"mode\\\": 420,\\n    \\\"sha256\\\": \\\"252ad5a20de034934c44179b0d32e5c718a3daada6592fdcb58f5d42a64dc4a0\\\"\\n  },\\n  \\\"tests/linux_clocksource_limits_native_cases.py\\\": {\\n    \\\"bytes\\\": 7785,\\n    \\\"git_blob\\\": \\\"31d7b1aa89bf70e7b8d0393e1dfc988ed85adfff\\\",\\n    \\\"mode\\\": 420,\\n    \\\"sha256\\\": \\\"6e60507f77c0c7bf0d2f334f59b52ddc2c2f63ac8e0df3ff0011c0c516cb753d\\\"\\n  },\\n  \\\"tests/test_linux_clocksource_limits_native_cases.py\\\": {\\n    \\\"bytes\\\": 21416,\\n    \\\"git_blob\\\": \\\"72b2ba20d8a7bcf7dc8ea188c91c917a71819ef6\\\",\\n    \\\"mode\\\": 420,\\n    \\\"sha256\\\": \\\"a3cf9a9a5c48b3654ec1a217592cd5b40c0e8e995c0c244a6d10e0e91e5389b4\\\"\\n  }\\n}''')\",\n    \"count\": 1,\n    \"position\": 437109\n  },\n  {\n    \"label\": \"current identity row CLOCKEVENT_CURRENT_FILES and full launcher/Make/workflow identities\",\n    \"old\": \"CLOCKEVENT_CURRENT_FILES = json.loads(r'''{\\n  \\\".github/workflows/native-linux-time64-values-v1.yml\\\": {\\n    \\\"bytes\\\": 14630,\\n    \\\"git_blob\\\": \\\"204ada9b6fc44a1e996c2278c70b475b9e1b96a0\\\",\\n    \\\"mode\\\": 420,\\n    \\\"sha256\\\": \\\"2a1db9c5d724b4e6b9a397df40b482916da719aa6d1b1de33e7cfeb6aec4d627\\\"\\n  },\\n  \\\"tests/linux_time64_native.py\\\": {\\n    \\\"bytes\\\": 52435,\\n    \\\"git_blob\\\": \\\"37f22aa8a2dc3b56d7ab7691b0bf8def1c8d40c9\\\",\\n    \\\"mode\\\": 420,\\n    \\\"sha256\\\": \\\"9ea45cd65d69205c9e057d5ac19409b3463b85f806a38505062f204b6c9307f9\\\"\\n  },\\n  \\\"tools/linux_time64_native.mk\\\": {\\n    \\\"bytes\\\": 13447,\\n    \\\"git_blob\\\": \\\"1575be9e0a2d1ca170657e91e8566aecc46f97d8\\\",\\n    \\\"mode\\\": 420,\\n    \\\"sha256\\\": \\\"3266c14f7743b4591042800d90db9bafef401a10125df92ba2ac66c22c46201f\\\"\\n  },\\n  \\\"tools/run_linux_ktime_leaf_checks.py\\\": {\\n    \\\"bytes\\\": 83208,\\n    \\\"git_blob\\\": \\\"069906751ead2313303f0f7aa0b102e2b3920b5b\\\",\\n    \\\"mode\\\": 420,\\n    \\\"sha256\\\": \\\"26d68d8d0235281e18b468068d409bf5b02f76ad0d450c76b7d0389ed334ad4f\\\"\\n  }\\n}''')\",\n    \"new\": \"CLOCKEVENT_CURRENT_FILES = json.loads(r'''{\\n  \\\".github/workflows/native-linux-time64-values-v1.yml\\\": {\\n    \\\"bytes\\\": 15175,\\n    \\\"git_blob\\\": \\\"21d7f50e885fbe9ce042a6f3db03633f5e2561b3\\\",\\n    \\\"mode\\\": 420,\\n    \\\"sha256\\\": \\\"778961b01e7baf3b2e418da95cba60f66646167846b1b92d1fc3950475a253c9\\\"\\n  },\\n  \\\"tests/linux_time64_native.py\\\": {\\n    \\\"bytes\\\": 52853,\\n    \\\"git_blob\\\": \\\"264d5a949a17af1871b7e170bdc6bec43ea4ed3f\\\",\\n    \\\"mode\\\": 420,\\n    \\\"sha256\\\": \\\"ab32a4f41a1607384bc49bb60e73b7b92a9602eafa53c2c38f539c56c469e138\\\"\\n  },\\n  \\\"tools/linux_time64_native.mk\\\": {\\n    \\\"bytes\\\": 13734,\\n    \\\"git_blob\\\": \\\"35f18772c2283ff8fdc3bbeadc685c20d66cd659\\\",\\n    \\\"mode\\\": 420,\\n    \\\"sha256\\\": \\\"bf808c4c68cca9e892622004eae98fe4f84c3942e5c0aaa2e9f5d85f6df1e93b\\\"\\n  },\\n  \\\"tools/run_linux_ktime_leaf_checks.py\\\": {\\n    \\\"bytes\\\": 89775,\\n    \\\"git_blob\\\": \\\"07dfc489e3992ea0a267e1e7053fad1571e5eeec\\\",\\n    \\\"mode\\\": 420,\\n    \\\"sha256\\\": \\\"b693e7e6a06da3630dcddab2cfa8c50c5438263078959108e6732770c6e0a498\\\"\\n  }\\n}''')\",\n    \"count\": 1,\n    \"position\": 504699\n  },\n  {\n    \"label\": \"current identity row NSECS_CURRENT_FILES and full launcher/Make/workflow identities\",\n    \"old\": \"NSECS_CURRENT_FILES = json.loads(r\\\"\\\"\\\"{\\n  \\\"tests/linux_time64_native.py\\\": {\\n    \\\"bytes\\\": 52435,\\n    \\\"sha256\\\": \\\"9ea45cd65d69205c9e057d5ac19409b3463b85f806a38505062f204b6c9307f9\\\",\\n    \\\"git_blob\\\": \\\"37f22aa8a2dc3b56d7ab7691b0bf8def1c8d40c9\\\",\\n    \\\"mode\\\": 420\\n  },\\n  \\\"tools/run_linux_ktime_leaf_checks.py\\\": {\\n    \\\"bytes\\\": 83208,\\n    \\\"sha256\\\": \\\"26d68d8d0235281e18b468068d409bf5b02f76ad0d450c76b7d0389ed334ad4f\\\",\\n    \\\"git_blob\\\": \\\"069906751ead2313303f0f7aa0b102e2b3920b5b\\\",\\n    \\\"mode\\\": 420\\n  },\\n  \\\"tools/linux_time64_native.mk\\\": {\\n    \\\"bytes\\\": 13447,\\n    \\\"sha256\\\": \\\"3266c14f7743b4591042800d90db9bafef401a10125df92ba2ac66c22c46201f\\\",\\n    \\\"git_blob\\\": \\\"1575be9e0a2d1ca170657e91e8566aecc46f97d8\\\",\\n    \\\"mode\\\": 420\\n  },\\n  \\\".github/workflows/native-linux-time64-values-v1.yml\\\": {\\n    \\\"bytes\\\": 14630,\\n    \\\"sha256\\\": \\\"2a1db9c5d724b4e6b9a397df40b482916da719aa6d1b1de33e7cfeb6aec4d627\\\",\\n    \\\"git_blob\\\": \\\"204ada9b6fc44a1e996c2278c70b475b9e1b96a0\\\",\\n    \\\"mode\\\": 420\\n  },\\n  \\\"docs/native-linux-nsecs-to-jiffies-hz-v1-shared-integration.md\\\": {\\n    \\\"bytes\\\": 4346,\\n    \\\"sha256\\\": \\\"0e29fa2efc8ebb02166437bd64e63b36c4a58de4f21115d599d6d47c3c3ea1e2\\\",\\n    \\\"git_blob\\\": \\\"c6d3641baaa759e17b939af3e363fbe0f018a945\\\",\\n    \\\"mode\\\": 420\\n  },\\n  \\\"tests/linux_nsecs_to_jiffies_hz_native_cases.py\\\": {\\n    \\\"bytes\\\": 8306,\\n    \\\"sha256\\\": \\\"7456d1e3e9aa6cdf973882689d45af814b6b4e9be333137d4f168e1190a3c10c\\\",\\n    \\\"git_blob\\\": \\\"c81c38b02b06603ebdde23c74797a38d2dd795c4\\\",\\n    \\\"mode\\\": 420\\n  },\\n  \\\"tests/test_linux_nsecs_to_jiffies_hz_native_cases.py\\\": {\\n    \\\"bytes\\\": 35772,\\n    \\\"sha256\\\": \\\"76dcdea45e6b0abf433a48a15d471859dc123abe0c8fdd1331399510b5ed7256\\\",\\n    \\\"git_blob\\\": \\\"7a1691dc5811ce6e8f92c5b3292b5bcb8e32ed64\\\",\\n    \\\"mode\\\": 420\\n  },\\n  \\\"docs/native-linux-nsecs-to-jiffies-hz-v1-native-integration.md\\\": {\\n    \\\"bytes\\\": 4141,\\n    \\\"sha256\\\": \\\"eb35b6be50e572ff785b39dcffbb142058d3a6076fa31d960ac0621e6e0b4c95\\\",\\n    \\\"git_blob\\\": \\\"0b1c44165986158951e1e5516c27fc32006695fb\\\",\\n    \\\"mode\\\": 420\\n  }\\n}\\\"\\\"\\\")\",\n    \"new\": \"NSECS_CURRENT_FILES = json.loads(r\\\"\\\"\\\"{\\n  \\\"tests/linux_time64_native.py\\\": {\\n    \\\"bytes\\\": 52853,\\n    \\\"sha256\\\": \\\"ab32a4f41a1607384bc49bb60e73b7b92a9602eafa53c2c38f539c56c469e138\\\",\\n    \\\"git_blob\\\": \\\"264d5a949a17af1871b7e170bdc6bec43ea4ed3f\\\",\\n    \\\"mode\\\": 420\\n  },\\n  \\\"tools/run_linux_ktime_leaf_checks.py\\\": {\\n    \\\"bytes\\\": 89775,\\n    \\\"sha256\\\": \\\"b693e7e6a06da3630dcddab2cfa8c50c5438263078959108e6732770c6e0a498\\\",\\n    \\\"git_blob\\\": \\\"07dfc489e3992ea0a267e1e7053fad1571e5eeec\\\",\\n    \\\"mode\\\": 420\\n  },\\n  \\\"tools/linux_time64_native.mk\\\": {\\n    \\\"bytes\\\": 13734,\\n    \\\"sha256\\\": \\\"bf808c4c68cca9e892622004eae98fe4f84c3942e5c0aaa2e9f5d85f6df1e93b\\\",\\n    \\\"git_blob\\\": \\\"35f18772c2283ff8fdc3bbeadc685c20d66cd659\\\",\\n    \\\"mode\\\": 420\\n  },\\n  \\\".github/workflows/native-linux-time64-values-v1.yml\\\": {\\n    \\\"bytes\\\": 15175,\\n    \\\"sha256\\\": \\\"778961b01e7baf3b2e418da95cba60f66646167846b1b92d1fc3950475a253c9\\\",\\n    \\\"git_blob\\\": \\\"21d7f50e885fbe9ce042a6f3db03633f5e2561b3\\\",\\n    \\\"mode\\\": 420\\n  },\\n  \\\"docs/native-linux-nsecs-to-jiffies-hz-v1-shared-integration.md\\\": {\\n    \\\"bytes\\\": 4346,\\n    \\\"sha256\\\": \\\"0e29fa2efc8ebb02166437bd64e63b36c4a58de4f21115d599d6d47c3c3ea1e2\\\",\\n    \\\"git_blob\\\": \\\"c6d3641baaa759e17b939af3e363fbe0f018a945\\\",\\n    \\\"mode\\\": 420\\n  },\\n  \\\"tests/linux_nsecs_to_jiffies_hz_native_cases.py\\\": {\\n    \\\"bytes\\\": 8306,\\n    \\\"sha256\\\": \\\"7456d1e3e9aa6cdf973882689d45af814b6b4e9be333137d4f168e1190a3c10c\\\",\\n    \\\"git_blob\\\": \\\"c81c38b02b06603ebdde23c74797a38d2dd795c4\\\",\\n    \\\"mode\\\": 420\\n  },\\n  \\\"tests/test_linux_nsecs_to_jiffies_hz_native_cases.py\\\": {\\n    \\\"bytes\\\": 35772,\\n    \\\"sha256\\\": \\\"76dcdea45e6b0abf433a48a15d471859dc123abe0c8fdd1331399510b5ed7256\\\",\\n    \\\"git_blob\\\": \\\"7a1691dc5811ce6e8f92c5b3292b5bcb8e32ed64\\\",\\n    \\\"mode\\\": 420\\n  },\\n  \\\"docs/native-linux-nsecs-to-jiffies-hz-v1-native-integration.md\\\": {\\n    \\\"bytes\\\": 4141,\\n    \\\"sha256\\\": \\\"eb35b6be50e572ff785b39dcffbb142058d3a6076fa31d960ac0621e6e0b4c95\\\",\\n    \\\"git_blob\\\": \\\"0b1c44165986158951e1e5516c27fc32006695fb\\\",\\n    \\\"mode\\\": 420\\n  }\\n}\\\"\\\"\\\")\",\n    \"count\": 1,\n    \"position\": 702972\n  },\n  {\n    \"label\": \"historical nsecs native restoration accepts exact new units inverse first\",\n    \"old\": \"def restore_nsecs_if_current(source):\\n    actual = static.git_blob(source.encode())\\n\",\n    \"new\": \"def restore_nsecs_if_current(source):\\n    source = restore_units_if_current(source)\\n    actual = static.git_blob(source.encode())\\n\",\n    \"count\": 1,\n    \"position\": 757766\n  },\n  {\n    \"label\": \"historical whole controls restoration accepts exact units inverse first\",\n    \"old\": \"def restore_nsecs_control_text(source):\\n    \\\"\\\"\\\"Restore the complete exact clockevent control parent before its historical checks.\\\"\\\"\\\"\\n\",\n    \"new\": \"def restore_nsecs_control_text(source):\\n    \\\"\\\"\\\"Restore the complete exact clockevent control parent before its historical checks.\\\"\\\"\\\"\\n    source = restore_units_control_text(source)\\n\",\n    \"count\": 1,\n    \"position\": 756470\n  },\n  {\n    \"label\": \"historical nsecs class explicitly uses full exact parent native\",\n    \"old\": \"class NsecsToJiffiesHzIntegrationControls(unittest.TestCase):\\n    @classmethod\\n    def setUpClass(cls):\\n        cls.current = (ROOT / \\\"tests/linux_time64_native.py\\\").read_text()\\n\",\n    \"new\": \"class NsecsToJiffiesHzIntegrationControls(unittest.TestCase):\\n    @classmethod\\n    def setUpClass(cls):\\n        cls.current = restore_units_if_current((ROOT / \\\"tests/linux_time64_native.py\\\").read_text())\\n\",\n    \"count\": 1,\n    \"position\": 763112\n  },\n  {\n    \"label\": \"historical complete-control inverse uses exact full units parent\",\n    \"old\": \"    def test_nsecs_full_inverse_and_all_prior_methods(self):\\n        parent = (ROOT / NSECS_CONTROL_PARENT).read_text()\\n        self.assertEqual(static.git_blob(parent.encode()), NSECS_CONTROL_PARENT_GIT)\\n        current = Path(__file__).read_text()\\n        prior, actual = nsecs_prior_methods(parent), nsecs_prior_methods(current)\\n        self.assertEqual(set(prior), set(actual))\\n        self.assertEqual(sum(prior[key] == actual[key] for key in prior),\\n                         NSECS_PRIOR_METHOD_COUNT - len(NSECS_PRIOR_METHOD_EDITS))\\n        for edit in reversed(NSECS_PRIOR_METHOD_EDITS):\\n            self.assertEqual(current.count(edit[\\\"new\\\"]), 1)\\n            current = current.replace(edit[\\\"new\\\"], edit[\\\"old\\\"], 1)\\n        self.assertEqual(nsecs_prior_methods(current), prior)\\n        current = Path(__file__).read_text()\\n        start = current.index(NSECS_BLOCK_START)\\n        end = current.index(NSECS_BLOCK_END, start) + len(NSECS_BLOCK_END)\\n        restored = current[:start] + current[end:]\\n        for edit in reversed(NSECS_OUTSIDE_EDITS):\\n            self.assertEqual(restored.count(edit[\\\"new\\\"]), edit.get(\\\"count\\\", 1))\\n            restored = restored.replace(edit[\\\"new\\\"], edit[\\\"old\\\"])\\n        self.assertEqual(restored, parent)\\n        self.assertEqual(static.git_blob(self.ancestor.encode()), NSECS_PARENT_NATIVE_GIT)\\n        for edit in NSECS_NATIVE_EDITS:\\n            with self.assertRaises(AssertionError):\\n                restore_nsecs_text(self.current.replace(edit[\\\"new\\\"], edit[\\\"new\\\"] + \\\" \\\", 1),\\n                                   NSECS_NATIVE_EDITS, NSECS_NATIVE_GIT, NSECS_PARENT_NATIVE_GIT)\\n        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])\\n\",\n    \"new\": \"    def test_nsecs_full_inverse_and_all_prior_methods(self):\\n        parent = (ROOT / NSECS_CONTROL_PARENT).read_text()\\n        self.assertEqual(static.git_blob(parent.encode()), NSECS_CONTROL_PARENT_GIT)\\n        current = restore_units_control_text(Path(__file__).read_text())\\n        prior, actual = nsecs_prior_methods(parent), nsecs_prior_methods(current)\\n        self.assertEqual(set(prior), set(actual))\\n        self.assertEqual(sum(prior[key] == actual[key] for key in prior),\\n                         NSECS_PRIOR_METHOD_COUNT - len(NSECS_PRIOR_METHOD_EDITS))\\n        for edit in reversed(NSECS_PRIOR_METHOD_EDITS):\\n            self.assertEqual(current.count(edit[\\\"new\\\"]), 1)\\n            current = current.replace(edit[\\\"new\\\"], edit[\\\"old\\\"], 1)\\n        self.assertEqual(nsecs_prior_methods(current), prior)\\n        current = restore_units_control_text(Path(__file__).read_text())\\n        start = current.index(NSECS_BLOCK_START)\\n        end = current.index(NSECS_BLOCK_END, start) + len(NSECS_BLOCK_END)\\n        restored = current[:start] + current[end:]\\n        for edit in reversed(NSECS_OUTSIDE_EDITS):\\n            self.assertEqual(restored.count(edit[\\\"new\\\"]), edit.get(\\\"count\\\", 1))\\n            restored = restored.replace(edit[\\\"new\\\"], edit[\\\"old\\\"])\\n        self.assertEqual(restored, parent)\\n        self.assertEqual(static.git_blob(self.ancestor.encode()), NSECS_PARENT_NATIVE_GIT)\\n        for edit in NSECS_NATIVE_EDITS:\\n            with self.assertRaises(AssertionError):\\n                restore_nsecs_text(self.current.replace(edit[\\\"new\\\"], edit[\\\"new\\\"] + \\\" \\\", 1),\\n                                   NSECS_NATIVE_EDITS, NSECS_NATIVE_GIT, NSECS_PARENT_NATIVE_GIT)\\n        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])\\n\",\n    \"count\": 1,\n    \"position\": 763887\n  },\n  {\n    \"label\": \"historical nsecs launcher uses complete exact units inverse before its unchanged assertions\",\n    \"old\": \"    def test_actual_nsecs_launcher_branch_collects_six_original_lists(self):\\n        current = (ROOT / CYC_LAUNCHER).read_text()\\n        parent = restore_nsecs_text(current, NSECS_LAUNCHER_EDITS,\\n                                     NSECS_LAUNCHER_GIT, NSECS_PARENT_LAUNCHER_GIT)\\n        self.assertEqual(parent, (ROOT / NSECS_LAUNCHER_PARENT).read_text())\\n        old, new = literal_assignment(parent,\\\"COMPONENTS\\\"), literal_assignment(current,\\\"COMPONENTS\\\")\\n        self.assertEqual({name:new[name] for name in old}, old)\\n        self.assertEqual(set(new)-set(old), {NSECS_COMPONENT})\\n        config = new[NSECS_COMPONENT]\\n        self.assertEqual(config[\\\"tests\\\"], [\\n            [\\\"tests/test_linux_nsecs_to_jiffies_hz_v1.py\\\",\\\"NsecsToJiffiesHzControls\\\",21]])\\n        self.assertEqual((config[\\\"expected_tests\\\"],config[\\\"expected_vectors\\\"]),(21,14828))\\n        self.assertIsNone(config[\\\"evidence_env\\\"])\\n        self.assertEqual(config[\\\"evidence_kind\\\"],\\\"nsecs_jiffies_globals\\\")\\n        self.assertEqual(config[\\\"source_commit\\\"],\\\"19b550485241f2966ebacbd75d9573d58379bf5e\\\")\\n        self.assertEqual(set(config[\\\"input_paths\\\"]),set(NSECS_ENTRY_PINS))\\n        old_pins,new_pins=literal_assignment(parent,\\\"SOURCE_PIN_TABLE\\\"),literal_assignment(current,\\\"SOURCE_PIN_TABLE\\\")\\n        self.assertEqual({name:new_pins[name] for name in old_pins},old_pins)\\n        self.assertEqual(new_pins,old_pins | NSECS_ENTRY_PINS)\\n        self.assertEqual(len(new_pins),NSECS_LAUNCHER_TOTAL_PINS)\\n        self.assertEqual(sum(row[\\\"expected_tests\\\"] for row in new.values()),NSECS_LAUNCHER_TOTAL_TESTS)\\n        self.assertEqual(sum(row[\\\"expected_vectors\\\"] for row in new.values()),NSECS_LAUNCHER_TOTAL_VECTORS)\\n        for node in ast.parse(parent).body:\\n            if isinstance(node,ast.FunctionDef) and node.name != \\\"run_controls\\\":\\n                self.assertEqual(complete_block(current,node.name),complete_block(parent,node.name))\\n        body=complete_block(current,\\\"run_controls\\\")\\n        for edit in reversed(NSECS_LAUNCHER_EDITS):\\n            if edit[\\\"new\\\"] in body:\\n                body=body.replace(edit[\\\"new\\\"],edit[\\\"old\\\"],1)\\n        self.assertEqual(body,complete_block(parent,\\\"run_controls\\\"))\\n        collector=ast.parse(complete_block(current,\\\"nsecs_jiffies_evidence\\\")).body[0]\\n        namespace={}\\n        exec(compile(ast.Module(body=[collector],type_ignores=[]),\\n                     \\\"nsecs-original-list-collection.pure-control\\\",\\\"exec\\\"),namespace)\\n        wide=[{\\\"word\\\":(1<<64)-1,\\\"full_hex\\\":\\\"feffffffffffffff\\\"}]\\n        keys=(\\\"CORPUS_OBSERVATIONS\\\",\\\"GOLDEN_OBSERVATIONS\\\",\\\"MUTANT_OBSERVATIONS\\\",\\n              \\\"DIVIDER_OBSERVATIONS\\\",\\\"PROPERTY_OBSERVATIONS\\\",\\\"PARSER_OBSERVATIONS\\\")\\n        model={key:copy.deepcopy(wide) for key in keys}\\n        spaces={config[\\\"tests\\\"][-1][0]:model}\\n        class OriginalCounter:\\n            COUNTERS={\\\"calls\\\":15698,\\\"returns\\\":15695,\\\"instructions\\\":(1<<64)-1}\\n        vectors,evidence,counters=namespace[\\\"nsecs_jiffies_evidence\\\"](spaces,config,OriginalCounter)\\n        self.assertIs(vectors,model[\\\"CORPUS_OBSERVATIONS\\\"])\\n        for key,original in ((\\\"goldens\\\",\\\"GOLDEN_OBSERVATIONS\\\"),(\\\"mutants\\\",\\\"MUTANT_OBSERVATIONS\\\"),\\n                             (\\\"divider\\\",\\\"DIVIDER_OBSERVATIONS\\\"),(\\\"properties\\\",\\\"PROPERTY_OBSERVATIONS\\\"),\\n                             (\\\"parser\\\",\\\"PARSER_OBSERVATIONS\\\")):\\n            self.assertIs(evidence[key],model[original])\\n        self.assertEqual(counters,OriginalCounter.COUNTERS)\\n        self.assertIsNot(counters,OriginalCounter.COUNTERS)\\n        self.assertEqual(model,{key:wide for key in keys})\\n\",\n    \"new\": \"    def test_actual_nsecs_launcher_branch_collects_six_original_lists(self):\\n        current = restore_units_if_current((ROOT / CYC_LAUNCHER).read_text())\\n        parent = restore_nsecs_text(current, NSECS_LAUNCHER_EDITS,\\n                                     NSECS_LAUNCHER_GIT, NSECS_PARENT_LAUNCHER_GIT)\\n        self.assertEqual(parent, (ROOT / NSECS_LAUNCHER_PARENT).read_text())\\n        old, new = literal_assignment(parent,\\\"COMPONENTS\\\"), literal_assignment(current,\\\"COMPONENTS\\\")\\n        self.assertEqual({name:new[name] for name in old}, old)\\n        self.assertEqual(set(new)-set(old), {NSECS_COMPONENT})\\n        config = new[NSECS_COMPONENT]\\n        self.assertEqual(config[\\\"tests\\\"], [\\n            [\\\"tests/test_linux_nsecs_to_jiffies_hz_v1.py\\\",\\\"NsecsToJiffiesHzControls\\\",21]])\\n        self.assertEqual((config[\\\"expected_tests\\\"],config[\\\"expected_vectors\\\"]),(21,14828))\\n        self.assertIsNone(config[\\\"evidence_env\\\"])\\n        self.assertEqual(config[\\\"evidence_kind\\\"],\\\"nsecs_jiffies_globals\\\")\\n        self.assertEqual(config[\\\"source_commit\\\"],\\\"19b550485241f2966ebacbd75d9573d58379bf5e\\\")\\n        self.assertEqual(set(config[\\\"input_paths\\\"]),set(NSECS_ENTRY_PINS))\\n        old_pins,new_pins=literal_assignment(parent,\\\"SOURCE_PIN_TABLE\\\"),literal_assignment(current,\\\"SOURCE_PIN_TABLE\\\")\\n        self.assertEqual({name:new_pins[name] for name in old_pins},old_pins)\\n        self.assertEqual(new_pins,old_pins | NSECS_ENTRY_PINS)\\n        self.assertEqual(len(new_pins),NSECS_LAUNCHER_TOTAL_PINS)\\n        self.assertEqual(sum(row[\\\"expected_tests\\\"] for row in new.values()),NSECS_LAUNCHER_TOTAL_TESTS)\\n        self.assertEqual(sum(row[\\\"expected_vectors\\\"] for row in new.values()),NSECS_LAUNCHER_TOTAL_VECTORS)\\n        for node in ast.parse(parent).body:\\n            if isinstance(node,ast.FunctionDef) and node.name != \\\"run_controls\\\":\\n                self.assertEqual(complete_block(current,node.name),complete_block(parent,node.name))\\n        body=complete_block(current,\\\"run_controls\\\")\\n        for edit in reversed(NSECS_LAUNCHER_EDITS):\\n            if edit[\\\"new\\\"] in body:\\n                body=body.replace(edit[\\\"new\\\"],edit[\\\"old\\\"],1)\\n        self.assertEqual(body,complete_block(parent,\\\"run_controls\\\"))\\n        collector=ast.parse(complete_block(current,\\\"nsecs_jiffies_evidence\\\")).body[0]\\n        namespace={}\\n        exec(compile(ast.Module(body=[collector],type_ignores=[]),\\n                     \\\"nsecs-original-list-collection.pure-control\\\",\\\"exec\\\"),namespace)\\n        wide=[{\\\"word\\\":(1<<64)-1,\\\"full_hex\\\":\\\"feffffffffffffff\\\"}]\\n        keys=(\\\"CORPUS_OBSERVATIONS\\\",\\\"GOLDEN_OBSERVATIONS\\\",\\\"MUTANT_OBSERVATIONS\\\",\\n              \\\"DIVIDER_OBSERVATIONS\\\",\\\"PROPERTY_OBSERVATIONS\\\",\\\"PARSER_OBSERVATIONS\\\")\\n        model={key:copy.deepcopy(wide) for key in keys}\\n        spaces={config[\\\"tests\\\"][-1][0]:model}\\n        class OriginalCounter:\\n            COUNTERS={\\\"calls\\\":15698,\\\"returns\\\":15695,\\\"instructions\\\":(1<<64)-1}\\n        vectors,evidence,counters=namespace[\\\"nsecs_jiffies_evidence\\\"](spaces,config,OriginalCounter)\\n        self.assertIs(vectors,model[\\\"CORPUS_OBSERVATIONS\\\"])\\n        for key,original in ((\\\"goldens\\\",\\\"GOLDEN_OBSERVATIONS\\\"),(\\\"mutants\\\",\\\"MUTANT_OBSERVATIONS\\\"),\\n                             (\\\"divider\\\",\\\"DIVIDER_OBSERVATIONS\\\"),(\\\"properties\\\",\\\"PROPERTY_OBSERVATIONS\\\"),\\n                             (\\\"parser\\\",\\\"PARSER_OBSERVATIONS\\\")):\\n            self.assertIs(evidence[key],model[original])\\n        self.assertEqual(counters,OriginalCounter.COUNTERS)\\n        self.assertIsNot(counters,OriginalCounter.COUNTERS)\\n        self.assertEqual(model,{key:wide for key in keys})\\n\",\n    \"count\": 1,\n    \"position\": 777080\n  },\n  {\n    \"label\": \"historical nsecs CI uses exact whole Make/workflow parents\",\n    \"old\": \"    def test_actual_nsecs_make_workflow_inverse_and_all_trigger_paths(self):\\n        make=(ROOT/\\\"tools/linux_time64_native.mk\\\").read_text()\\n        workflow=(ROOT/\\\".github/workflows/native-linux-time64-values-v1.yml\\\").read_text()\\n        previous_make=restore_limits_text(make,NSECS_MAKE_EDITS,NSECS_MAKE_GIT,NSECS_PARENT_MAKE_GIT)\\n        previous_workflow=restore_limits_text(workflow,NSECS_WORKFLOW_EDITS,NSECS_WORKFLOW_GIT,NSECS_PARENT_WORKFLOW_GIT)\\n        recipe=('test-linux-time64-nsecs_to_jiffies_hz-source:\\\\n'\\n                '\\\\t$(call time64_alias_logged,nsecs-to-jiffies-hz-source,tools/run_linux_ktime_leaf_checks.py'\\n                ' --component nsecs_to_jiffies_hz --output \\\"$(TIME64_NATIVE_WORK)/nsecs-to-jiffies-hz-source\\\")\\\\n')\\n        self.assertEqual(make.count(recipe),1)\\n        self.assertEqual(make[make.index(\\\"build-linux-time64-native:\\\\n\\\"):],\\n                         previous_make[previous_make.index(\\\"build-linux-time64-native:\\\\n\\\"):])\\n        self.assertEqual(make[make.index(\\\"define time64_alias_logged\\\\n\\\"):make.index(\\\"\\\\nendef\\\")],\\n                         previous_make[previous_make.index(\\\"define time64_alias_logged\\\\n\\\"):previous_make.index(\\\"\\\\nendef\\\")])\\n        additions=set(NSECS_WORKFLOW_PATH_ADDITIONS)\\n        for event in (\\\"push\\\",\\\"pull_request\\\"):\\n            current=clock_workflow_patterns(workflow,event)\\n            before=clock_workflow_patterns(previous_workflow,event)\\n            self.assertEqual([name for name in current if name not in additions],before)\\n            self.assertTrue(additions<=set(current))\\n            for relative in {path.relative_to(ROOT).as_posix() for path in nsecs_inputs()}:\\n                self.assertTrue(any(github_path_pattern(relative,pattern) for pattern in current),\\n                                (event,relative))\\n        self.assertEqual(workflow.count(\\\", nsecs_to_jiffies_hz]\\\"),1)\\n        self.assertEqual(workflow[workflow.index(\\\"\\\\npermissions:\\\\n\\\"):].replace(\\n            \\\", nsecs_to_jiffies_hz]\\\",\\\"]\\\",1),previous_workflow[previous_workflow.index(\\\"\\\\npermissions:\\\\n\\\"):])\\n        self.assertEqual(ACTUAL_EXECUTION_EVENTS,[])\\n\\n\",\n    \"new\": \"    def test_actual_nsecs_make_workflow_inverse_and_all_trigger_paths(self):\\n        make=restore_units_if_current((ROOT/\\\"tools/linux_time64_native.mk\\\").read_text())\\n        workflow=restore_units_if_current((ROOT/\\\".github/workflows/native-linux-time64-values-v1.yml\\\").read_text())\\n        previous_make=restore_limits_text(make,NSECS_MAKE_EDITS,NSECS_MAKE_GIT,NSECS_PARENT_MAKE_GIT)\\n        previous_workflow=restore_limits_text(workflow,NSECS_WORKFLOW_EDITS,NSECS_WORKFLOW_GIT,NSECS_PARENT_WORKFLOW_GIT)\\n        recipe=('test-linux-time64-nsecs_to_jiffies_hz-source:\\\\n'\\n                '\\\\t$(call time64_alias_logged,nsecs-to-jiffies-hz-source,tools/run_linux_ktime_leaf_checks.py'\\n                ' --component nsecs_to_jiffies_hz --output \\\"$(TIME64_NATIVE_WORK)/nsecs-to-jiffies-hz-source\\\")\\\\n')\\n        self.assertEqual(make.count(recipe),1)\\n        self.assertEqual(make[make.index(\\\"build-linux-time64-native:\\\\n\\\"):],\\n                         previous_make[previous_make.index(\\\"build-linux-time64-native:\\\\n\\\"):])\\n        self.assertEqual(make[make.index(\\\"define time64_alias_logged\\\\n\\\"):make.index(\\\"\\\\nendef\\\")],\\n                         previous_make[previous_make.index(\\\"define time64_alias_logged\\\\n\\\"):previous_make.index(\\\"\\\\nendef\\\")])\\n        additions=set(NSECS_WORKFLOW_PATH_ADDITIONS)\\n        for event in (\\\"push\\\",\\\"pull_request\\\"):\\n            current=clock_workflow_patterns(workflow,event)\\n            before=clock_workflow_patterns(previous_workflow,event)\\n            self.assertEqual([name for name in current if name not in additions],before)\\n            self.assertTrue(additions<=set(current))\\n            for relative in {path.relative_to(ROOT).as_posix() for path in nsecs_inputs()}:\\n                self.assertTrue(any(github_path_pattern(relative,pattern) for pattern in current),\\n                                (event,relative))\\n        self.assertEqual(workflow.count(\\\", nsecs_to_jiffies_hz]\\\"),1)\\n        self.assertEqual(workflow[workflow.index(\\\"\\\\npermissions:\\\\n\\\"):].replace(\\n            \\\", nsecs_to_jiffies_hz]\\\",\\\"]\\\",1),previous_workflow[previous_workflow.index(\\\"\\\\npermissions:\\\\n\\\"):])\\n        self.assertEqual(ACTUAL_EXECUTION_EVENTS,[])\\n\\n\",\n    \"count\": 1,\n    \"position\": 782632\n  },\n  {\n    \"label\": \"snapshot exact units union\",\n    \"old\": \"    before = nsecs_snapshot()\\n\",\n    \"new\": \"    before = units_snapshot()\\n\",\n    \"count\": 1,\n    \"position\": 787711\n  },\n  {\n    \"label\": \"append fifteen current units checks after all original154\",\n    \"old\": \"    suite = unittest.TestSuite((historical, added, clock, cyc, adapter, mult, mult_adapter, limits, clockevent, nsecs))\\n    assert suite.countTestCases() == 154\\n\",\n    \"new\": \"    units = unittest.defaultTestLoader.loadTestsFromTestCase(Jiffies64UnitsIntegrationControls)\\n    assert units.countTestCases() == 15\\n    suite = unittest.TestSuite((historical, added, clock, cyc, adapter, mult, mult_adapter, limits, clockevent, nsecs, units))\\n    assert suite.countTestCases() == 169\\n\",\n    \"count\": 1,\n    \"position\": 789819\n  },\n  {\n    \"label\": \"full expanded input readback\",\n    \"old\": \"    after = nsecs_snapshot()\\n\",\n    \"new\": \"    after = units_snapshot()\\n\",\n    \"count\": 1,\n    \"position\": 790184\n  },\n  {\n    \"label\": \"report complete configured source/native CI without execution credit\",\n    \"old\": \"    static.write_json(OUTPUT / \\\"report.json\\\", report)\\n\",\n    \"new\": \"    report.update({\\n        \\\"source_revision\\\": \\\"jiffies64-to-units-hz-native-integration-source-r2\\\",\\n        \\\"current_native_git\\\": UNITS_NATIVE_GIT,\\n        \\\"current_launcher_git\\\": UNITS_LAUNCHER_GIT,\\n        \\\"current_static_git\\\": THREE_STATIC_GIT,\\n        \\\"retained_prior_shared_methods\\\": 126,\\n        \\\"retained_prior_shared_methods_whole\\\": 123,\\n        \\\"prior_shared_methods_extended_by_explicit_parent_restoration\\\": 3,\\n        \\\"retained_adapter_methods\\\": 28,\\n        \\\"new_jiffies64_units_integration_controls\\\": 15,\\n        \\\"units_original_source24_reexecuted\\\": False,\\n        \\\"units_independent_adapter16_reexecuted\\\": False,\\n        \\\"units_original_source24_report\\\": \\\"4b3b37327e0ba602d5070317e0bc2c51bd021417\\\",\\n        \\\"units_independent_adapter16_report\\\": \\\"48c42b66c2cfbcd271b344f1bc5956e5b2919ed2\\\",\\n        \\\"units_corpus_vectors\\\": 27122 if result.wasSuccessful() else None,\\n        \\\"units_synthetic_observer\\\": UNITS_SYNTHETIC_EVIDENCE,\\n        \\\"units_actual_native_calls\\\": 0,\\n        \\\"units_native_plan_calls\\\": 216976,\\n        \\\"units_native_plan_journal_events\\\": 433952,\\n        \\\"units_native_plan_alignments\\\": list(range(8)),\\n        \\\"units_native_plan_complete_root_span_bytes\\\": 16386936,\\n        \\\"units_source_pins\\\": UNITS_SOURCE_PINS,\\n        \\\"units_prior_control_parent\\\": UNITS_CONTROL_PARENT_GIT,\\n        \\\"shared_native_component_count\\\": 19,\\n        \\\"units_ci_matrix_configured\\\": True,\\n        \\\"units_ci_job_observed\\\": False,\\n        \\\"units_launcher_source_inputs\\\": 28,\\n        \\\"units_launcher_original_lists\\\": 7,\\n        \\\"units_launcher_source_tests\\\": 24,\\n        \\\"current_candidate_control_scope\\\": (\\n            \\\"All previous154 controls retained:123 whole shared methods,three exact whole-parent \\\"\\n            \\\"restoration extensions,and28 unchanged earlier adapter methods. Fifteen new current \\\"\\n            \\\"units checks include216976 full synthetic observations,never native calls.\\\"),\\n        \\\"source_scope\\\": (\\n            \\\"Exact union of prior240 control paths,33 immutable units source/adapter functional \\\"\\n            \\\"inputs,new guide,and complete prior control/launcher fixtures. Actual unique input count is \\\"\\n            \\\"measured from the union. No complete native/launcher import; named pure functions \\\"\\n            \\\"and independent integer models only. Original units24/adapter16 are not rerun. \\\"\\n            \\\"Full launcher/Make/workflow source wiring is checked without dispatch or original suite replay. \\\"\\n            \\\"Compiler/gate/stack/loader paths remain unchanged.\\\"),\\n    })\\n    static.write_json(OUTPUT / \\\"report.json\\\", report)\\n\",\n    \"count\": 1,\n    \"position\": 807045\n  },\n  {\n    \"label\": \"Update the current scalar entry Make/workflow pins after the units CI registration; no program or check changes\",\n    \"old\": \"SCALARS_ENTRY_PINS = {\\n  \\\"tools/run_linux_ktime_scalars_v1_checks.py\\\": {\\n    \\\"bytes\\\": 23334,\\n    \\\"sha256\\\": \\\"1cf5a3a5ee8e96dca26c2dfc7576c7165957b7222453720bf572ecdb76187781\\\",\\n    \\\"git_blob\\\": \\\"5909e51c018a1f309c1bc9360fe1a348aeb1cf88\\\",\\n    \\\"mode\\\": 420\\n  },\\n  \\\"tools/linux_time64_native.mk\\\": {\\n    \\\"bytes\\\": 13447,\\n    \\\"git_blob\\\": \\\"1575be9e0a2d1ca170657e91e8566aecc46f97d8\\\",\\n    \\\"mode\\\": 420,\\n    \\\"sha256\\\": \\\"3266c14f7743b4591042800d90db9bafef401a10125df92ba2ac66c22c46201f\\\"\\n  },\\n  \\\".github/workflows/native-linux-time64-values-v1.yml\\\": {\\n    \\\"bytes\\\": 14630,\\n    \\\"git_blob\\\": \\\"204ada9b6fc44a1e996c2278c70b475b9e1b96a0\\\",\\n    \\\"mode\\\": 420,\\n    \\\"sha256\\\": \\\"2a1db9c5d724b4e6b9a397df40b482916da719aa6d1b1de33e7cfeb6aec4d627\\\"\\n  }\\n}\",\n    \"new\": \"SCALARS_ENTRY_PINS = {\\n  \\\"tools/run_linux_ktime_scalars_v1_checks.py\\\": {\\n    \\\"bytes\\\": 23334,\\n    \\\"sha256\\\": \\\"1cf5a3a5ee8e96dca26c2dfc7576c7165957b7222453720bf572ecdb76187781\\\",\\n    \\\"git_blob\\\": \\\"5909e51c018a1f309c1bc9360fe1a348aeb1cf88\\\",\\n    \\\"mode\\\": 420\\n  },\\n  \\\"tools/linux_time64_native.mk\\\": {\\n    \\\"bytes\\\": 13734,\\n    \\\"git_blob\\\": \\\"35f18772c2283ff8fdc3bbeadc685c20d66cd659\\\",\\n    \\\"mode\\\": 420,\\n    \\\"sha256\\\": \\\"bf808c4c68cca9e892622004eae98fe4f84c3942e5c0aaa2e9f5d85f6df1e93b\\\"\\n  },\\n  \\\".github/workflows/native-linux-time64-values-v1.yml\\\": {\\n    \\\"bytes\\\": 15175,\\n    \\\"git_blob\\\": \\\"21d7f50e885fbe9ce042a6f3db03633f5e2561b3\\\",\\n    \\\"mode\\\": 420,\\n    \\\"sha256\\\": \\\"778961b01e7baf3b2e418da95cba60f66646167846b1b92d1fc3950475a253c9\\\"\\n  }\\n}\",\n    \"count\": 1,\n    \"position\": 9402\n  }\n]")


def restore_units_text(source, edits, current_git, parent_git):
    """Admit only complete exact current/parent text before restoring an ancestor."""
    actual = static.git_blob(source.encode())
    if actual == parent_git:
        return source
    assert actual == current_git
    for edit in reversed(edits):
        assert source.count(edit["new"]) == edit["count"]
        source = source.replace(edit["new"], edit["old"])
    assert static.git_blob(source.encode()) == parent_git
    return source


def restore_units_if_current(source):
    """Normalize only exact complete native/launcher/Make/workflow candidates."""
    actual = static.git_blob(source.encode())
    for current, parent, edits in (
        (UNITS_NATIVE_GIT, UNITS_PARENT_NATIVE_GIT, UNITS_NATIVE_EDITS),
        (UNITS_LAUNCHER_GIT, UNITS_PARENT_LAUNCHER_GIT, UNITS_LAUNCHER_EDITS),
        (UNITS_MAKE_GIT, UNITS_PARENT_MAKE_GIT, UNITS_MAKE_EDITS),
        (UNITS_WORKFLOW_GIT, UNITS_PARENT_WORKFLOW_GIT, UNITS_WORKFLOW_EDITS),
    ):
        if actual == current:
            return restore_units_text(source, edits, current, parent)
    return source


def restore_units_control_text(source):
    """Restore the whole nsecs control parent, retaining unknown-source refusal downstream."""
    if static.git_blob(source.encode()) == UNITS_CONTROL_PARENT_GIT:
        return source
    if UNITS_BLOCK_START not in source:
        return source
    assert source.count(UNITS_BLOCK_START) == source.count(UNITS_BLOCK_END) == 1
    start = source.index(UNITS_BLOCK_START)
    end = source.index(UNITS_BLOCK_END, start) + len(UNITS_BLOCK_END)
    source = source[:start] + source[end:]
    for edit in reversed(UNITS_OUTSIDE_EDITS):
        assert source.count(edit["new"]) == edit["count"]
        source = source.replace(edit["new"], edit["old"])
    assert static.git_blob(source.encode()) == UNITS_CONTROL_PARENT_GIT
    return source


def units_inputs():
    return sorted(set(nsecs_inputs()) | {ROOT / name for name in UNITS_SOURCE_PINS}
                  | {ROOT / name for name in UNITS_CURRENT_FILES}
                  | {ROOT / UNITS_CONTROL_PARENT, ROOT / UNITS_LAUNCHER_PARENT})


def units_snapshot():
    result = {}
    for path in units_inputs():
        assert path.resolve() == path and path.is_file() and not path.is_symlink()
        raw = path.read_bytes()
        result[path.relative_to(ROOT).as_posix()] = {
            "bytes": len(raw), "sha256": static.sha(raw),
            "git_blob": static.git_blob(raw), "mode": stat.S_IMODE(path.stat().st_mode)}
    return result


def units_prior_methods(source):
    wanted = set(UNITS_PRIOR_CLASSES)
    lines, result = source.splitlines(keepends=True), {}
    for node in ast.parse(source).body:
        if isinstance(node, ast.ClassDef) and node.name in wanted:
            for child in node.body:
                if isinstance(child, ast.FunctionDef) and child.name.startswith("test_"):
                    result[(node.name, child.name)] = "".join(lines[child.lineno - 1:child.end_lineno])
    assert len(result) == 126
    return result


def units_data_branch(source, root, subject):
    whole = ast.parse(complete_block(source, "source_paths")).body[0]
    expected = ast.parse('if subject["name"] == "jiffies64_to_units_hz":\n'
                         '    paths.update(subject["cases"].author_data_paths(ROOT, component=subject["name"]))\n').body[0]
    nodes = [node for node in whole.body
             if isinstance(node, ast.If) and ast.dump(node) == ast.dump(expected)]
    assert len(nodes) == 1
    namespace = {"ROOT": root, "subject": subject, "paths": set()}
    exec(compile(ast.Module(body=nodes, type_ignores=[]),
                 "exact-jiffies64-units-data-insertion.pure-control", "exec"), namespace)
    return namespace["paths"]


def units_observation(case, alignment, functions, subject):
    result, expected = subject["cases"].expected(case)
    roots = []
    for index, value in enumerate(case["args"]):
        if isinstance(value, int):
            continue
        prefix = functions["guard"](index, 0, 32 + alignment)
        suffix = functions["guard"](index, 1, 32)
        base = 0x400000 + index * 0x10000
        roots.append({"index": index, "allocation_address": base,
                      "address": base + len(prefix),
                      "before_hex": (prefix + bytes(value) + suffix).hex(),
                      "after_hex": (prefix + bytes(expected[index]) + suffix).hex()})
    return {"id": case["id"], "entry": case["entry"], "alignment": alignment,
            "result": result, "arguments": functions["encoded_arguments"](case["args"]),
            "roots": roots}


def units_model_journal(subject, functions, rows):
    path = OUTPUT / "jiffies64-units-synthetic-observations.jsonl"
    per_entry = {name: 0 for name in UNITS_EXPORTS}
    records = spans = successes = refusals = 0
    with path.open("x", encoding="utf-8") as stream:
        for alignment in functions["campaign_alignments"](subject):
            for case in rows:
                assert case["output_index"] == 2
                observation = units_observation(case, alignment, functions, subject)
                span = functions["validate_observation"](case, alignment, observation, subject)
                assert len(observation["roots"]) == 1 and observation["roots"][0]["index"] == 2
                spans += span
                records += 1
                per_entry[case["entry"]] += 1
                if observation["result"] == 0:
                    successes += 1
                else:
                    assert observation["result"] == (1 << 64) - 22
                    assert all(root["before_hex"] == root["after_hex"]
                               for root in observation["roots"])
                    refusals += 1
                stream.write(json.dumps(observation, sort_keys=True) + "\n")
    assert records == 216976 and per_entry == dict(zip(UNITS_EXPORTS, (108512, 108464)))
    assert successes == 216176 and refusals == 800
    assert spans == 16386936
    raw = path.read_bytes()
    result = {"path": str(path), "bytes": len(raw), "sha256": static.sha(raw),
              "git_blob": static.git_blob(raw), "mode": stat.S_IMODE(path.stat().st_mode),
              "rows": records, "complete_synthetic_root_span_bytes": spans,
              "per_entry": per_entry, "mutable_view_observations": records,
              "view_successes": successes, "view_refusals": refusals,
              "scope": "Independent integer/full-byte model with synthetic roots only; zero native calls"}
    UNITS_SYNTHETIC_EVIDENCE.update(result)
    return result


def units_json_assignment(source, name):
    nodes = [node.value for node in ast.parse(source).body
             if isinstance(node, ast.Assign) and len(node.targets) == 1
             and isinstance(node.targets[0], ast.Name) and node.targets[0].id == name]
    assert len(nodes) == 1
    call = nodes[0]
    assert isinstance(call, ast.Call) and len(call.args) == 1 and not call.keywords
    assert ast.dump(call.func) == ast.dump(ast.parse("json.loads", mode="eval").body)
    raw = ast.literal_eval(call.args[0])
    assert type(raw) is str
    return json.loads(raw)


def units_literal_goldens():
    tree = ast.parse((ROOT / UNITS_GOLDENS).read_bytes())
    assert len(tree.body) == 1 and isinstance(tree.body[0], ast.Assign)
    assignment = tree.body[0]
    assert len(assignment.targets) == 1 and isinstance(assignment.targets[0], ast.Name)
    assert assignment.targets[0].id == "GOLDENS"
    rows = ast.literal_eval(assignment.value)
    assert type(rows) is tuple and len(rows) == 36
    assert all(type(row) is tuple and len(row) == 7 for row in rows)
    assert len({row[0] for row in rows}) == 36
    return rows


class Jiffies64UnitsIntegrationControls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.current = (ROOT / "tests/linux_time64_native.py").read_text()
        assert static.git_blob(cls.current.encode()) == UNITS_NATIVE_GIT
        cls.ancestor = restore_units_if_current(cls.current)
        assert static.git_blob(cls.ancestor.encode()) == UNITS_PARENT_NATIVE_GIT
        cls.helper = (ROOT / "tests/linux_time64_native_static.py").read_bytes()
        assert static.git_blob(cls.helper) == THREE_STATIC_GIT
        cls.functions = pure_clock_functions(cls.current, ROOT)
        cls.subject = cls.functions["component"](UNITS_COMPONENT)
        cls.rows = cls.functions["validate_cases"](cls.subject)

    def test_units_complete_inverses_and_all_original154_controls(self):
        parent = (ROOT / UNITS_CONTROL_PARENT).read_text()
        self.assertEqual(static.git_blob(parent.encode()), UNITS_CONTROL_PARENT_GIT)
        current = Path(__file__).read_text()
        prior, actual = units_prior_methods(parent), units_prior_methods(current)
        self.assertEqual(set(prior), set(actual))
        self.assertEqual(sum(prior[key] == actual[key] for key in prior), 123)
        restored_methods = current
        for edit in reversed(UNITS_PRIOR_METHOD_EDITS):
            self.assertEqual(restored_methods.count(edit["new"]), 1)
            restored_methods = restored_methods.replace(edit["new"], edit["old"], 1)
        self.assertEqual(units_prior_methods(restored_methods), prior)
        self.assertEqual(restore_units_control_text(current), parent)
        self.assertEqual(self.ancestor, (ROOT /
            "tests/fixtures/linux_jiffies64_to_units_hz_native_adapter/linux_time64_native.0b8c.py.txt").read_text())
        forward = self.ancestor
        for edit in UNITS_NATIVE_EDITS:
            self.assertEqual(forward.count(edit["old"]), edit["count"])
            forward = forward.replace(edit["old"], edit["new"])
        self.assertEqual(forward, self.current)
        for edit in UNITS_NATIVE_EDITS:
            bad = self.current.replace(edit["new"], edit["new"] + " ", 1)
            self.assertNotEqual(static.git_blob(bad.encode()), UNITS_NATIVE_GIT)
            self.assertNotEqual(restore_units_if_current(bad), self.ancestor)
        for path, methods in (("tests/test_linux_clocksource_cyc2ns_native_cases.py", 14),
                              ("tests/test_linux_clock_mult_shift_native_cases.py", 14)):
            raw = (ROOT / path).read_bytes()
            classes = [node for node in ast.parse(raw).body if isinstance(node, ast.ClassDef)]
            actual_methods = [node for cls in classes for node in cls.body
                              if isinstance(node, ast.FunctionDef) and node.name.startswith("test_")]
            self.assertEqual(len(actual_methods), methods)
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])

    def test_actual_units_nineteen_component_registry_and_prior_policies(self):
        old = literal_assignment(self.ancestor, "COMPONENTS")
        corpora = literal_assignment(self.ancestor, "CORPUS_MODULES")
        self.assertEqual(len(old), 18)
        self.assertEqual(literal_assignment(self.current, "COMPONENTS"),
                         old | {UNITS_COMPONENT: "linux_jiffies64_to_units_hz_v1"})
        self.assertEqual(literal_assignment(self.current, "CORPUS_MODULES"),
                         corpora | {UNITS_COMPONENT: ("linux_jiffies64_to_units_hz_native_cases",
                                                       "linux_jiffies64_to_units_hz_native_cases")})
        self.assertIs(self.subject["cases"], self.subject["reference"])
        self.assertEqual(self.subject["cases"].__name__, "linux_jiffies64_to_units_hz_native_cases")
        self.assertEqual(tuple(self.subject["reference"].EXPORTS), UNITS_EXPORTS)
        previous = pure_clock_functions(self.ancestor, ROOT)
        for name in old:
            for codes in ([1], [1,1,1,1,1,1], [6,7], [1,7], [1,1,1,1,7]):
                sample = {"name": name, "exports": [{"parameter_codes": codes}]}
                self.assertEqual(self.functions["campaign_alignments"](sample),
                                 previous["campaign_alignments"](sample))
        self.assertEqual(self.functions["campaign_alignments"](self.subject), tuple(range(8)))
        self.assertEqual(literal_assignment(self.current, "ALIGNMENTS"), (0,1))

    def test_actual_units_two_records_whole_abi_and_unchanged_u64_admission(self):
        contract = self.subject["contract"]
        raw = self.subject["abi"].read_bytes()
        self.assertEqual(static.git_blob(raw), "c6aa0d4d3e21e50fb8cf5e637c416cb85296c298")
        records = [[name, 2, [1,1,7], 1, 12, 4, 0, 1] for name in UNITS_EXPORTS]
        self.assertEqual(self.functions["expected_records"](self.subject), records)
        self.assertEqual(static.expected_records(contract), records)
        self.assertEqual(static.composition(contract), {
            "roles": ["time64"], "exports": list(UNITS_EXPORTS), "objects": 1,
            "records": 2, "relocations": 0, "export_count": 2, "metadata_bytes": 672})
        self.assertEqual(contract["expected_object"]["metadata_bytes"], 32 + 320 * len(records))
        self.assertEqual(contract["source_counts"], {"functions":5, "blocks":25, "instructions":131})
        self.assertEqual(contract["output_bytes"], 8)
        self.assertFalse(contract["default_runtime_integrated"])
        self.assertEqual(contract["full_linux_acceptance"], "HOLD")
        variants = []
        for key, value in (("profile", "other"), ("imports", ["foreign"]),
                           ("import_count", 1), ("export_count", 3)):
            bad = copy.deepcopy(contract); bad[key] = value; variants.append(bad)
        for index, key, value in ((0,"scalar_register_words",7), (1,"metadata_contract",0),
                                  (0,"parameter_codes",[6,6,7]), (1,"effect_mask",-1)):
            bad = copy.deepcopy(contract); bad["exports"][index][key] = value; variants.append(bad)
        for index in range(2):
            bad = copy.deepcopy(contract)
            bad["exports"][index].update(result="bool", result_code=5, canonical_result_values=[0,1])
            variants.append(bad)
        for bad in variants:
            with self.assertRaises(AssertionError):
                static.composition(bad)
        self.assertEqual(static.git_blob(self.helper), THREE_STATIC_GIT)

    def test_actual_units_nineteen_pins_sixteen_linux_and_scoped_data_branch(self):
        import linux_jiffies64_to_units_hz_native_cases as adapter
        author = (ROOT / "tools/author_linux_jiffies64_to_units_hz_v1.py").read_text()
        original_pins = units_json_assignment(author, "PINS")
        self.assertEqual(tuple(original_pins), adapter.AUTHOR_DATA_PINS)
        body = complete_block(self.current, "source_paths")
        insertion = ('    if subject["name"] == "jiffies64_to_units_hz":\n'
                     '        paths.update(subject["cases"].author_data_paths(ROOT, component=subject["name"]))\n')
        self.assertEqual(body.count(insertion), 1)
        self.assertLess(body.index(insertion), body.index("    pending = list(paths)"))
        self.assertEqual(body.replace(insertion, "", 1), complete_block(self.ancestor, "source_paths"))
        self.assertEqual(units_data_branch(self.current, ROOT, self.subject),
                         {ROOT / pin["path"] for pin in adapter.AUTHOR_DATA_PINS})
        self.assertEqual(len(adapter.AUTHOR_DATA_PINS), 19)
        class ForbiddenCases:
            def author_data_paths(self, *args, **kwargs):
                raise AssertionError("unrelated component must not read units data")
        for name in literal_assignment(self.ancestor, "COMPONENTS"):
            self.assertEqual(units_data_branch(self.current, object(),
                                              {"name": name, "cases": ForbiddenCases()}), set())
        lock_name = "compatibility/native-linux-jiffies64-to-units-hz-v1-linux-source-lock.json"
        lock = json.loads((ROOT / lock_name).read_bytes())
        self.assertEqual(len(lock["files"]), 16)
        self.assertTrue(all(row["local_path"] == row["path"] for row in lock["files"]))
        linux_paths = {row["local_path"] for row in lock["files"]}
        self.assertEqual(linux_paths, {pin["path"] for pin in adapter.AUTHOR_DATA_PINS
                                      if pin["path"].startswith("tests/linux_reference/")})
        self.assertEqual(self.functions["locked_linux_paths"](self.subject),
                         {ROOT / lock_name} | {ROOT / name for name in linux_paths})
        fields = ("bytes","sha256","git_blob","mode")
        by_path = {pin["path"]:pin for pin in original_pins}
        for item in lock["files"]:
            self.assertEqual({k:item[k] for k in fields},
                             {k:by_path[item["local_path"]][k] for k in fields})
        self.assertEqual(self.subject["contract"]["linux_reference"],
                         {"commit":lock["commit"],"lock":lock_name})

    def test_actual_units_all27122_rows_and_eight_offset_synthetic_journal(self):
        self.assertEqual(len(self.rows), 27122)
        self.assertEqual({name:sum(row["entry"] == name for row in self.rows)
                          for name in UNITS_EXPORTS},dict(zip(UNITS_EXPORTS,(13564,13558))))
        result = units_model_journal(self.subject,self.functions,self.rows)
        self.assertEqual(result["rows"],216976)
        self.assertEqual(result["complete_synthetic_root_span_bytes"],16386936)
        self.assertEqual((result["view_successes"],result["view_refusals"]),(216176,800))
        self.assertEqual(ACTUAL_EXECUTION_EVENTS,[])

    def test_actual_units_original_fields_order_raw_words_and_owned_outputs(self):
        import linux_jiffies64_to_units_hz_v1_cases as original_cases
        import linux_jiffies64_to_units_hz_v1_reference as original_reference
        original = tuple(original_cases.cases())
        self.assertEqual(len(original),len(self.rows))
        self.assertEqual(len({id(row["args"][2]) for row in self.rows}),len(self.rows))
        for index,(initial,row) in enumerate(zip(original,self.rows)):
            original_fields = vars(initial)
            self.assertEqual({key:row[key] for key in original_fields},original_fields)
            self.assertEqual(set(row),set(original_fields)|{"id","entry","output_index","origin","args"})
            self.assertEqual((row["id"],row["entry"],row["output_index"]),
                             (initial.name,initial.function,2))
            self.assertEqual(row["origin"],"original-jiffies64-to-units-source-corpus")
            self.assertEqual(row["args"][:2],(initial.raw_ticks,initial.raw_hz))
            self.assertIs(type(row["args"]),tuple)
            self.assertIs(type(row["args"][2]),bytearray)
            self.assertEqual(bytes(row["args"][2]),
                             bytes((53+17*index+43*offset)&255 for offset in range(initial.output_length)))
            before = self.functions["encoded_arguments"](row["args"])
            status,after = self.subject["cases"].expected(row)
            expected_status,expected_output = original_reference.expected_bytes(
                initial.function,initial.raw_ticks,initial.raw_hz,initial.output_length)
            self.assertEqual(status,expected_status)
            self.assertEqual(after[:2],(initial.raw_ticks,initial.raw_hz))
            self.assertIsNot(after[2],row["args"][2])
            self.assertEqual(bytes(after[2]),bytes(row["args"][2]) if expected_output is None else expected_output)
            self.assertEqual(self.functions["encoded_arguments"](row["args"]),before)
        self.assertEqual(ACTUAL_EXECUTION_EVENTS,[])

    def test_actual_units_literal_goldens_high_hz_words_and_wrap_before_division(self):
        mask = (1<<64)-1
        for name,kind,ticks,hz,length,status,value in units_literal_goldens():
            self.assertIn(kind,("nsecs","msecs"))
            entry = UNITS_EXPORTS[0] if kind == "nsecs" else UNITS_EXPORTS[1]
            case = {"id":"literal/"+name,"entry":entry,"output_index":2,
                    "args":(ticks,hz,bytearray((13+41*i)&255 for i in range(length)))}
            actual,after = self.subject["cases"].expected(case)
            self.assertEqual(actual,status)
            if status == 0:
                self.assertEqual(int.from_bytes(after[2],"little"),value)
            else:
                self.assertEqual(bytes(after[2]),bytes(case["args"][2]))
            for offset in range(8):
                good = units_observation(case,offset,self.functions,self.subject)
                self.assertEqual(self.functions["validate_observation"](case,offset,good,self.subject),
                                 64+offset+length)
        for entry in UNITS_EXPORTS:
            for hz in (12,13,125,1000,12287):
                for high in (1,0x80000000,0xffffffff):
                    raw_hz = (high<<32)|hz
                    case = {"id":"raw-hz","entry":entry,"output_index":2,
                            "args":(mask,raw_hz,bytearray(b"\xa5"*8))}
                    original_status,original = self.subject["cases"].expected(case)
                    low = dict(case,args=(mask,hz,bytearray(b"\xa5"*8)))
                    low_status,after = self.subject["cases"].expected(low)
                    self.assertEqual((original_status,bytes(original[2])),(low_status,bytes(after[2])))
                    good = units_observation(case,7,self.functions,self.subject)
                    for index in (0,1):
                        words = list(case["args"]); words[index] &= (1<<32)-1
                        bad = dict(good,arguments=self.functions["encoded_arguments"](words))
                        with self.assertRaises(AssertionError):
                            self.functions["validate_observation"](case,7,bad,self.subject)
        for entry,ticks,hz,wanted in ((UNITS_EXPORTS[0],73786976295,12,13482794),
                                      (UNITS_EXPORTS[1],18446744073709552,13,29),
                                      (UNITS_EXPORTS[1],mask,1000,mask)):
            case = {"id":"wrap","entry":entry,"output_index":2,"args":(ticks,hz,bytearray(8))}
            status,after = self.subject["cases"].expected(case)
            self.assertEqual((status,int.from_bytes(after[2],"little")),(0,wanted))

    def test_actual_units_shape_hz_refusals_and_complete_raw_status(self):
        mask = (1<<64)-1
        for entry in UNITS_EXPORTS:
            for length,hz in ((0,1000),(1,1000),(7,1000),(9,1000),(64,1000),
                              (8,0),(8,11),(8,12288),(8,mask)):
                case = {"id":"refusal","entry":entry,"output_index":2,
                        "args":(mask,hz,bytearray((31+17*i)&255 for i in range(length)))}
                before = self.functions["encoded_arguments"](case["args"])
                status,after = self.subject["cases"].expected(case)
                self.assertEqual(status,mask-21)
                self.assertEqual(self.functions["encoded_arguments"](after),before)
                for offset in range(8):
                    good = units_observation(case,offset,self.functions,self.subject)
                    self.assertEqual(self.functions["validate_observation"](case,offset,good,self.subject),
                                     64+offset+length)
                    self.assertEqual(good["roots"][0]["before_hex"],good["roots"][0]["after_hex"])
                    for wrong in (-22,0,22,False,float(mask-21),mask):
                        with self.assertRaises(AssertionError):
                            self.functions["validate_observation"](
                                case,offset,dict(good,result=wrong),self.subject)
            case = {"id":"success","entry":entry,"output_index":2,
                    "args":(mask,1000,bytearray(b"\x95"*8))}
            good = units_observation(case,0,self.functions,self.subject)
            for wrong in (-1,mask,1,False,0.0):
                with self.assertRaises(AssertionError):
                    self.functions["validate_observation"](case,0,dict(good,result=wrong),self.subject)

    def test_actual_units_full_root_guards_addresses_and_record_mutants(self):
        mask=(1<<64)-1
        for entry in UNITS_EXPORTS:
            for length,hz in ((0,1000),(7,1000),(8,1000),(8,11),(9,1000)):
                case={"id":"units-geometry","entry":entry,"output_index":2,
                      "args":(mask,hz,bytearray(b"\x96"*length))}
                for offset in range(8):
                    good=units_observation(case,offset,self.functions,self.subject)
                    self.functions["validate_observation"](case,offset,good,self.subject)
                    root=good["roots"][0]
                    initial,after=bytes.fromhex(root["before_hex"]),bytes.fromhex(root["after_hex"])
                    variants=[]
                    for position in {0,31+offset,len(after)-1,
                                     min(32+offset,len(after)-1),min(39+offset,len(after)-1)}:
                        bad=bytearray(after);bad[position]^=1
                        variants.append(dict(root,after_hex=bad.hex()))
                    bad=bytearray(initial);bad[-1]^=1
                    variants.extend((dict(root,before_hex=bad.hex()),dict(root,index=1),
                                     dict(root,address=root["address"]+1),
                                     dict(root,allocation_address=-1),
                                     dict(root,address=(1<<64)+root["address"])))
                    for changed in variants:
                        with self.assertRaises(AssertionError):
                            self.functions["validate_observation"](
                                case,offset,dict(good,roots=[changed]),self.subject)
                    for changed in (dict(good,roots=[]),dict(good,roots=[root,root]),
                                    dict(good,alignment=(offset+1)%8),
                                    dict(good,entry="unknown"),dict(good,id="changed")):
                        with self.assertRaises(AssertionError):
                            self.functions["validate_observation"](case,offset,changed,self.subject)
        self.assertEqual(ACTUAL_EXECUTION_EVENTS,[])

    def test_actual_units_machine_functions_static_guard_and_four_word_marshal_unchanged(self):
        old_nodes=[node for node in ast.parse(self.ancestor).body
                   if isinstance(node,(ast.FunctionDef,ast.ClassDef))]
        current_nodes=[node for node in ast.parse(self.current).body
                       if isinstance(node,(ast.FunctionDef,ast.ClassDef))]
        self.assertEqual(len(old_nodes),len(current_nodes))
        changed={"source_paths","campaign_alignments"}
        same=0
        for node in old_nodes:
            if node.name not in changed:
                self.assertEqual(complete_block(self.current,node.name),
                                 complete_block(self.ancestor,node.name),node.name)
                same+=1
        self.assertEqual(same,37)  # 36 functions plus the complete GuardedRoot class
        for name in ("run_host","verify_host","loaded_exports","GuardedRoot","validate_observation",
                     "inspect_object","text_binding","measure_stack","build","verify_build"):
            self.assertEqual(complete_block(self.current,name),complete_block(self.ancestor,name))
        self.assertEqual([sum(2 if code in (6,7) else 1 for code in row["parameter_codes"])
                          for row in self.subject["exports"]],[4,4])
        self.assertEqual([[i for i,code in enumerate(row["parameter_codes"]) if code in (6,7)]
                          for row in self.subject["exports"]],[[2],[2]])
        self.assertIn("function.restype = ctypes.c_uint64",complete_block(self.current,"loaded_exports"))
        self.assertNotIn("ctypes.c_bool",self.current)
        self.assertEqual(check_gnu_link_command_contract(self.helper.decode())["recorded_argument_count"],10)
        self.assertEqual(static.git_blob(self.helper),THREE_STATIC_GIT)

    def test_actual_units_strict_pin_missing_mode_content_and_canonical_path(self):
        import linux_jiffies64_to_units_hz_native_cases as adapter
        with tempfile.TemporaryDirectory(prefix="units-shared-data-",dir=OUTPUT) as temporary:
            root=Path(temporary)
            payload=b"pure-data-identity"
            path=root/"data.bin"
            path.write_bytes(payload);path.chmod(0o644)
            pin={"path":"data.bin","bytes":len(payload),"sha256":static.sha(payload),
                 "git_blob":static.git_blob(payload),"mode":0o644}
            self.assertEqual(adapter._checked_pin(root,pin),path)
            for key,value in (("bytes",len(payload)+1),("sha256","0"*64),
                              ("git_blob","0"*40),("mode",0o600)):
                with self.assertRaises(AssertionError):
                    adapter._checked_pin(root,{**pin,key:value})
            path.write_bytes(b"x"*len(payload))
            with self.assertRaises(AssertionError):
                adapter._checked_pin(root,pin)
            path.write_bytes(payload);path.chmod(0o600)
            with self.assertRaises(AssertionError):
                adapter._checked_pin(root,pin)
            path.chmod(0o644)
            for relative in ("../data.bin",str(path)):
                with self.assertRaises(AssertionError):
                    adapter._checked_pin(root,{**pin,"path":relative})
            link=root/"link.bin"
            link.symlink_to(path)
            with self.assertRaises(AssertionError):
                adapter._checked_pin(root,{**pin,"path":"link.bin"})
            path.unlink()
            with self.assertRaises(FileNotFoundError):
                adapter._checked_pin(root,pin)
        for item in (object(),None,37):
            self.assertEqual(adapter.author_data_paths(item,component="values"),set())

    def test_actual_units_complete_declared_sources_and_current_cli_ci(self):
        for relative,pin in {**UNITS_SOURCE_PINS,**UNITS_CURRENT_FILES,
                             UNITS_CONTROL_PARENT:UNITS_CONTROL_PARENT_PIN,
                             UNITS_LAUNCHER_PARENT:UNITS_LAUNCHER_PARENT_PIN}.items():
            path=ROOT/relative
            self.assertTrue(path.resolve()==path and path.is_file() and not path.is_symlink())
            raw=path.read_bytes()
            self.assertEqual({"bytes":len(raw),"sha256":static.sha(raw),"git_blob":static.git_blob(raw),
                              "mode":stat.S_IMODE(path.stat().st_mode)},pin,relative)
        self.assertEqual(len(nsecs_inputs()),240)
        exact=set(nsecs_inputs())|{ROOT/name for name in UNITS_SOURCE_PINS}|{
            ROOT/name for name in UNITS_CURRENT_FILES}|{ROOT/UNITS_CONTROL_PARENT,ROOT/UNITS_LAUNCHER_PARENT}
        self.assertEqual(set(units_inputs()),exact)
        self.assertEqual(len(units_inputs()),len(exact))
        self.assertEqual(set(UNITS_SOURCE_PINS),set(
            name for name in UNITS_SOURCE_PINS if not name.startswith("docs/")))
        for relative in ("tools/run_linux_ktime_leaf_checks.py","tools/linux_time64_native.mk",
                         ".github/workflows/native-linux-time64-values-v1.yml"):
            pin=NSECS_CURRENT_FILES[relative]
            raw=(ROOT/relative).read_bytes()
            self.assertEqual({"bytes":len(raw),"sha256":static.sha(raw),"git_blob":static.git_blob(raw),
                              "mode":stat.S_IMODE((ROOT/relative).stat().st_mode)},pin)
        self.assertEqual(complete_block(self.current,"main"),complete_block(self.ancestor,"main"))
        active=complete_block(Path(__file__).read_text(),"main")
        self.assertNotIn("import test_linux_jiffies64_to_units_hz_v1",active)
        self.assertNotIn("import test_linux_jiffies64_to_units_hz_native_cases",active)
        self.assertEqual(active.count("loadTestsFromTestCase(Jiffies64UnitsIntegrationControls)"),1)
        self.assertEqual(active.count("suite.countTestCases() == 169"),1)
        self.assertEqual(ACTUAL_EXECUTION_EVENTS,[])


    def test_actual_units_launcher_whole_inverse_seven_lists_and_fuel_counters(self):
        current = (ROOT / CYC_LAUNCHER).read_text()
        parent = restore_units_text(current, UNITS_LAUNCHER_EDITS,
                                    UNITS_LAUNCHER_GIT, UNITS_PARENT_LAUNCHER_GIT)
        self.assertEqual(parent, (ROOT / UNITS_LAUNCHER_PARENT).read_text())
        old, new = literal_assignment(parent, "COMPONENTS"), literal_assignment(current, "COMPONENTS")
        self.assertEqual(len(old), 10)
        self.assertEqual({name:new[name] for name in old}, old)
        self.assertEqual(set(new) - set(old), {UNITS_COMPONENT})
        config = new[UNITS_COMPONENT]
        self.assertEqual(config["tests"], [
            ["tests/test_linux_jiffies64_to_units_hz_v1.py", "Jiffies64ToUnitsHzControls", 24]])
        self.assertEqual((config["expected_tests"], config["expected_vectors"]), (24, 27122))
        self.assertIsNone(config["evidence_env"])
        self.assertEqual(config["evidence_kind"], "jiffies64_units_globals")
        self.assertEqual(config["source_commit"], "a55480689d0832770c4980458c73572db2f70c87")
        self.assertEqual(set(config["input_paths"]), set(UNITS_ENTRY_PINS))
        old_pins = literal_assignment(parent, "SOURCE_PIN_TABLE")
        new_pins = literal_assignment(current, "SOURCE_PIN_TABLE")
        self.assertEqual({name:new_pins[name] for name in old_pins}, old_pins)
        self.assertEqual(new_pins, old_pins | UNITS_ENTRY_PINS)
        self.assertEqual((len(old_pins), len(new_pins)), (159, 171))
        self.assertEqual(sum(row["expected_tests"] for row in new.values()), 210)
        self.assertEqual(sum(row["expected_vectors"] for row in new.values()), 114500)
        for node in ast.parse(parent).body:
            if isinstance(node, ast.FunctionDef) and node.name != "run_controls":
                self.assertEqual(complete_block(current, node.name), complete_block(parent, node.name))
        body = complete_block(current, "run_controls")
        branch = ('        elif config["evidence_kind"] == "jiffies64_units_globals":\n'
                  '            vectors, evidence, interpreter_counters = jiffies64_units_evidence(\n'
                  '                namespaces, config, sys.modules.get(config["text_module"]))\n')
        self.assertEqual(body.count(branch), 1)
        self.assertEqual(body.replace(branch, "", 1), complete_block(parent, "run_controls"))
        collector = ast.parse(complete_block(current, "jiffies64_units_evidence")).body[0]
        namespace = {}
        exec(compile(ast.Module(body=[collector], type_ignores=[]),
                     "jiffies64-units-original-list-collector.pure-control", "exec"), namespace)
        keys = ("CORPUS_OBSERVATIONS", "GOLDEN_OBSERVATIONS", "MUTANT_OBSERVATIONS",
                "GCD_OBSERVATIONS", "DIVIDER_OBSERVATIONS", "PROPERTY_OBSERVATIONS",
                "PARSER_OBSERVATIONS")
        model = {key:[{"source_list":key, "word":(1<<64)-1, "nanosecond_word":(1<<63)+1}]
                 for key in keys}
        before = copy.deepcopy(model)
        class ActualCounters:
            COUNTERS = {"calls":28104, "returns":28093, "instructions":(1<<64)-1,
                        "blocks":(1<<63)+1, "parses":73}
        vectors, evidence, counters = namespace["jiffies64_units_evidence"](
            {config["tests"][0][0]:model}, config, ActualCounters)
        self.assertIs(vectors, model["CORPUS_OBSERVATIONS"])
        for name, key in (("goldens","GOLDEN_OBSERVATIONS"), ("mutants","MUTANT_OBSERVATIONS"),
                          ("gcd","GCD_OBSERVATIONS"), ("divider","DIVIDER_OBSERVATIONS"),
                          ("properties","PROPERTY_OBSERVATIONS"), ("parser","PARSER_OBSERVATIONS")):
            self.assertIs(evidence[name], model[key])
        self.assertEqual(counters, ActualCounters.COUNTERS)
        self.assertIsNot(counters, ActualCounters.COUNTERS)
        self.assertEqual(counters["calls"] - counters["returns"], 11)
        self.assertEqual(model, before)
        empty = namespace["jiffies64_units_evidence"]({}, config, None)
        self.assertEqual(empty[0], [])
        self.assertEqual(empty[2], {})
        self.assertTrue(all(empty[1][key] == [] for key in
                            ("goldens","mutants","gcd","divider","properties","parser")))
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])

    def test_actual_units_launcher_exact28_stage_and_refuse_input_drift(self):
        current = (ROOT / CYC_LAUNCHER).read_text()
        config = literal_assignment(current, "COMPONENTS")[UNITS_COMPONENT]
        table = literal_assignment(current, "SOURCE_PIN_TABLE")
        pins = {name:table[name] for name in config["input_paths"]}
        self.assertEqual(pins, UNITS_ENTRY_PINS)
        self.assertEqual(len(pins), 28)
        self.assertFalse(any(name.startswith("docs/") for name in pins))
        self.assertNotIn("tests/test_linux_jiffies64_to_units_hz_native_cases.py", pins)
        functions = pure_leaf_entry_filesystem(current)
        with tempfile.TemporaryDirectory(prefix="units-entry-", dir=OUTPUT) as folder:
            base = Path(folder).resolve()
            before, buffers = functions["read_inputs"](ROOT, pins)
            stage = base / "HeptaKernel"
            staged = functions["copy_stage"](ROOT, stage, before, buffers, pins)
            self.assertEqual(functions["inventory"](stage, pins), set(pins))
            self.assertEqual({name:{key:row[key] for key in ("bytes","sha256","git_blob","mode")}
                              for name,row in staged.items()}, pins)
            for path, class_name, count in config["tests"]:
                self.assertEqual(len(functions["exact_tests"](buffers[path], class_name, count)), count)
            victim = stage / "src/linux_jiffies64_to_units_hz_v1.hepta"
            raw = victim.read_bytes()
            victim.write_bytes(raw + b"\n")
            with self.assertRaises(ValueError):
                functions["read_inputs"](stage, pins)
            victim.write_bytes(raw)
            victim.chmod(0o600)
            with self.assertRaises(ValueError):
                functions["read_inputs"](stage, pins)
            victim.chmod(0o644)
            extra = stage / "undeclared"
            extra.write_bytes(b"x")
            with self.assertRaises(ValueError):
                functions["inventory"](stage, pins)
            extra.unlink()
            victim.unlink()
            with self.assertRaises(FileNotFoundError):
                functions["read_inputs"](stage, pins)
            victim.write_bytes(raw)
            victim.chmod(0o644)
            self.assertEqual(set(functions["read_inputs"](stage, pins)[0]), set(pins))
            self.assertEqual(functions["read_inputs"](ROOT, pins)[0], before)
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])

    def test_actual_units_make_matrix_and_each_event_path_contract(self):
        make = (ROOT / "tools/linux_time64_native.mk").read_text()
        workflow = (ROOT / ".github/workflows/native-linux-time64-values-v1.yml").read_text()
        previous_make = restore_units_text(make, UNITS_MAKE_EDITS,
                                            UNITS_MAKE_GIT, UNITS_PARENT_MAKE_GIT)
        previous_workflow = restore_units_text(workflow, UNITS_WORKFLOW_EDITS,
                                                UNITS_WORKFLOW_GIT, UNITS_PARENT_WORKFLOW_GIT)
        recipe = ('test-linux-time64-jiffies64_to_units_hz-source:\n'
                  '\t$(call time64_alias_logged,jiffies64-to-units-hz-source,tools/run_linux_ktime_leaf_checks.py --component jiffies64_to_units_hz --output "$(TIME64_NATIVE_WORK)/jiffies64-to-units-hz-source")\n')
        self.assertEqual(make.count(recipe), 1)
        phony = [line for line in make.splitlines() if line.startswith(".PHONY:")]
        self.assertEqual(sum("test-linux-time64-jiffies64_to_units_hz-source" in line.split()
                             for line in phony), 1)
        self.assertEqual(make[make.index("build-linux-time64-native:\n"):],
                         previous_make[previous_make.index("build-linux-time64-native:\n"):])
        self.assertEqual(make[make.index("define time64_alias_logged\n"):make.index("\nendef")],
                         previous_make[previous_make.index("define time64_alias_logged\n"):previous_make.index("\nendef")])
        additions = set(UNITS_WORKFLOW_PATH_ADDITIONS)
        self.assertEqual(len(additions), 4)
        for event in ("push", "pull_request"):
            current = clock_workflow_patterns(workflow, event)
            before = clock_workflow_patterns(previous_workflow, event)
            self.assertEqual([name for name in current if name not in additions], before)
            self.assertTrue(additions <= set(current))
            self.assertTrue(additions.isdisjoint(before))
            for relative in {path.relative_to(ROOT).as_posix() for path in units_inputs()}:
                self.assertTrue(any(github_path_pattern(relative, pattern) for pattern in current),
                                (event, relative))
            for name in additions:
                reduced = [value for value in current if value != name]
                witness = name[:-2] + "nested/evidence.txt" if name.endswith("**") else name
                self.assertTrue(github_path_pattern(witness, name))
                self.assertFalse(any(github_path_pattern(witness, pattern) for pattern in reduced),
                                 (event, name, witness))
        marker = "        component: ["
        line = next(line for line in workflow.splitlines() if line.startswith(marker))
        old_line = next(line for line in previous_workflow.splitlines() if line.startswith(marker))
        names = line[len(marker):-1].split(", ")
        old_names = old_line[len(marker):-1].split(", ")
        self.assertEqual(names, old_names + [UNITS_COMPONENT])
        self.assertEqual(len(names), 19)
        self.assertEqual(workflow[workflow.index("\npermissions:\n"):].replace(
            ", jiffies64_to_units_hz]", "]", 1),
                         previous_workflow[previous_workflow.index("\npermissions:\n"):])
        for required in ("check-linux-time64-native-controls",
                         'test-linux-time64-${{ matrix.component }}-source',
                         "restore-linux-time64-native-tools build-linux-time64-native run-linux-time64-native verify-linux-time64-native",
                         "timeout-minutes: 15", "if: always()", "include-hidden-files: true"):
            self.assertIn(required, workflow)
        self.assertEqual(ACTUAL_EXECUTION_EVENTS, [])


# End current jiffies64 units integration.


def main():
    global OUTPUT
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    assert args.output.is_absolute()
    OUTPUT = args.output.resolve()
    assert OUTPUT == args.output and not OUTPUT.is_relative_to(ROOT) and not ROOT.is_relative_to(OUTPUT)
    OUTPUT.mkdir(parents=True, exist_ok=False, mode=0o700)
    before = units_snapshot()
    historical = unittest.defaultTestLoader.loadTestsFromTestCase(StaticAdmissionControls)
    added = unittest.defaultTestLoader.loadTestsFromTestCase(ThreeLeafIntegrationControls)
    assert historical.countTestCases() == 45 and added.countTestCases() == 11
    clock = unittest.defaultTestLoader.loadTestsFromTestCase(ClocksourceIntegrationControls)
    assert clock.countTestCases() == 10
    cyc = unittest.defaultTestLoader.loadTestsFromTestCase(Cyc2nsIntegrationControls)
    assert cyc.countTestCases() == 12
    import os
    adapter_output = OUTPUT / "adapter-temporary"
    adapter_output.mkdir(mode=0o700)
    previous_adapter_output = os.environ.get("HEPTA_CYC2NS_ADAPTER_OUTPUT")
    os.environ["HEPTA_CYC2NS_ADAPTER_OUTPUT"] = str(adapter_output)
    import test_linux_clocksource_cyc2ns_native_cases as cyc_adapter_tests
    adapter = unittest.defaultTestLoader.loadTestsFromTestCase(
        cyc_adapter_tests.ClocksourceCyc2nsNativeAdapterTests)
    assert adapter.countTestCases() == 14
    mult = unittest.defaultTestLoader.loadTestsFromTestCase(MultShiftIntegrationControls)
    assert mult.countTestCases() == 12
    mult_adapter_output = OUTPUT / "mult-shift-adapter-temporary"
    mult_adapter_output.mkdir(mode=0o700)
    previous_mult_adapter_output = os.environ.get("HEPTA_CLOCK_MULT_SHIFT_ADAPTER_OUTPUT")
    os.environ["HEPTA_CLOCK_MULT_SHIFT_ADAPTER_OUTPUT"] = str(mult_adapter_output)
    import test_linux_clock_mult_shift_native_cases as mult_adapter_tests
    mult_adapter = unittest.defaultTestLoader.loadTestsFromTestCase(
        mult_adapter_tests.ClockMultShiftNativeAdapterTests)
    assert mult_adapter.countTestCases() == 14
    limits = unittest.defaultTestLoader.loadTestsFromTestCase(LimitsIntegrationControls)
    assert limits.countTestCases() == 12
    clockevent = unittest.defaultTestLoader.loadTestsFromTestCase(ClockeventIntegrationControls)
    assert clockevent.countTestCases() == 12
    nsecs = unittest.defaultTestLoader.loadTestsFromTestCase(NsecsToJiffiesHzIntegrationControls)
    assert nsecs.countTestCases() == 12
    units = unittest.defaultTestLoader.loadTestsFromTestCase(Jiffies64UnitsIntegrationControls)
    assert units.countTestCases() == 15
    suite = unittest.TestSuite((historical, added, clock, cyc, adapter, mult, mult_adapter, limits, clockevent, nsecs, units))
    assert suite.countTestCases() == 169
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    after = units_snapshot()
    assert after == before and ACTUAL_EXECUTION_EVENTS == []
    adapter_evidence_path = OUTPUT / "cyc2ns-adapter-model-evidence.json"
    static.write_json(adapter_evidence_path, cyc_adapter_tests.EVIDENCE)
    adapter_evidence_raw = adapter_evidence_path.read_bytes()
    report = {"schema": "heptakernel.time64-static-admission-source-controls.v1",
              "status": "PASS" if result.wasSuccessful() else "FAIL",
              "tests": result.testsRun, "failures": len(result.failures), "errors": len(result.errors),
              "complete_latest_native_inverse": True if result.wasSuccessful() else None,
              "retained_source_control_methods_not_reexecuted": 42,
              "source_inputs": before, "source_inputs_unchanged": True,
              "actual_forbidden_execution_events": ACTUAL_EXECUTION_EVENTS,
              "synthetic_load_event_controls_only": True,
              "source_revision": "clocksource-cyc2ns-native-integration-source-r1",
              "retained_clocksource_control_methods_whole": 66,
              "new_cyc2ns_integration_controls": 12,
              "new_cyc2ns_adapter_model_controls": 14,
              "cyc2ns_original_source14_reexecuted": False,
              "cyc2ns_corpus_vectors": 4964 if result.wasSuccessful() else None,
              "cyc2ns_synthetic_observer": CYC_SYNTHETIC_EVIDENCE,
              "cyc2ns_adapter_evidence": {
                  "path": str(adapter_evidence_path), "bytes": len(adapter_evidence_raw),
                  "sha256": static.sha(adapter_evidence_raw),
                  "git_blob": static.git_blob(adapter_evidence_raw),
                  "mode": stat.S_IMODE(adapter_evidence_path.stat().st_mode)},
              "cyc2ns_adapter_output": {"previous": previous_adapter_output,
                                        "active": str(adapter_output)},
              "cyc2ns_actual_native_calls": 0,
              "cyc2ns_native_plan_calls": 39712,
              "cyc2ns_native_plan_journal_events": 79424,
              "cyc2ns_native_plan_alignments": list(range(8)),
              "clock_native_parent_git": CLOCK_NATIVE_GIT,
              "historical_launcher_fixture": CLOCK_LAUNCHER,
              "current_launcher_git": CYC_LAUNCHER_GIT,
              "retained_order_whole_control_methods": 44,
              "order_make_control_methods_extended": 1,
              "retained_three_leaf_whole_control_methods": 11,
              "new_clocksource_integration_controls": 10,
              "historical_control_scope": "All 66 preceding methods retained byte for byte; explicit complete native/Make/workflow ancestors and exact five-branch launcher data fixture; actual static helper unchanged",
              "current_candidate_control_scope": "12 current cyc2ns contract/observer/CI methods plus 14 independent adapter/model methods; 39712 synthetic observations are not native calls",
              "current_native_git": CYC_NATIVE_GIT,
              "three_leaf_native_parent_git": THREE_NATIVE_GIT,
              "clock_source_pins": CLOCK_SOURCE_PINS,
              "clock_model_vectors": 19900 if result.wasSuccessful() else None,
              "clock_model_execution_scope": "Independent integer model and synthetic recorder; no native calls",
              "source_launcher_original_suites_reexecuted": False,
              "order_native_git": THREE_ORDER_NATIVE_GIT,
              "pair_native_git": THREE_PAIR_NATIVE_GIT,
              "current_static_git": THREE_STATIC_GIT,
              "three_leaf_source_pins": THREE_SOURCE_PINS,
              "original_leaf_and_adapter_suites_reexecuted": False,
              "shared_full_native_closure_measured": False,
              "retained_r9_whole_control_methods": 35,
              "new_order_integration_controls": 10,
              "retained_r9_explicit_input_count": len(inputs()),
              "complete_current_explicit_input_count": len(before),
              "complete_frozen_r9_native_inverse": True if result.wasSuccessful() else None,
              "complete_frozen_r7_helper_inverse": True if result.wasSuccessful() else None,
              "order_native_parent_git": ORDER_PREVIOUS_NATIVE_GIT,
              "order_static_parent_git": ORDER_PREVIOUS_STATIC_GIT,
              "order_source_pins": ORDER_SOURCE_PINS,
              "order_abi": ORDER_ABI,
              "order_result_codes": [1, 5, 5],
              "order_model_vectors": 8475 if result.wasSuccessful() else None,
              "order_case_execution_scope": "pure oracle/synthetic fields only",
              "retained_r8_whole_control_methods": 26,
              "r8_control_methods_extended": 3,
              "new_ktime_scalar_control_methods": 6,
              "complete_frozen_r8_native_inverse": True if result.wasSuccessful() else None,
              "preserved_frozen_r8_native_git": SCALARS_PREVIOUS_NATIVE_GIT,
              "scalar_source_commit": SCALARS_SOURCE_COMMIT,
              "scalar_source_pins": SCALARS_SOURCE_PINS,
              "scalar_entry_pins": SCALARS_ENTRY_PINS,
              "historical_r7_retained_r6_whole_control_methods": 15,
              "historical_r7_r6_rename_only_control_methods": 1,
              "historical_r7_r6_control_methods_extended": 3,
              "historical_r7_new_control_methods": 4,
              "retained_r7_whole_control_methods": 19,
              "r7_control_methods_extended": 4,
              "new_ktime_control_methods": 6,
              "complete_frozen_r7_native_inverse": True if result.wasSuccessful() else None,
              "preserved_frozen_r7_native_git": R7_NATIVE_GIT,
              "preserved_frozen_r7_static_helper_git": R7_STATIC_HELPER_GIT,
              "ktime_full_source_pins": KTIME_CONTROL_PINS,
              "complete_published_ktime_native_inverse": True if result.wasSuccessful() else None,
              "preserved_published_ktime_native_git": PUBLISHED_KTIME_NATIVE_GIT,
              "preserved_published_ktime_commit": PUBLISHED_KTIME_COMMIT,
              "preserved_published_ktime_corpus_adapter": KTIME_CONTROL_PINS[KTIME_ADAPTER],
              "complete_frozen_r6_native_and_helper_inverse": True if result.wasSuccessful() else None,
              "preserved_frozen_r6_native_git": R6_STATIC_NATIVE_GIT,
              "preserved_frozen_r6_helper_git": R6_STATIC_HELPER_GIT,
              "bool_profile_scope": "Only exact complete jiffies5 bool and order3 mixed [u64,bool,bool] sources and ABIs",
              "jiffies_pins": static.JIFFIES_PINS,
              "complete_frozen_r5_native_inverse": True if result.wasSuccessful() else None,
              "preserved_frozen_r5_native_git": PREVIOUS_STATIC_NATIVE_GIT,
              "source_scope": "Explicit 144-path control inventory derived from the full previous129 and original cyc2ns22, current adapter/controls/doc and two exact historical fixtures. No complete generic or launcher module import; named pure value/data/filesystem functions and independent models only. Source14 is not repeated and native build closure is not yet measured.",
              "preserved_external_baseline_git": BASE_NATIVE_GIT,
              "preserved_external_validator_git": ORDINARY_ELF_GIT,
              "component_abis": COMPONENT_ABIS,
              "explicit_gnu_hash_contract_checked": result.wasSuccessful(),
              "retained_failed_link_fixtures": FAILED_LINK_FIXTURES,
              "failed_elf_validation_scope": "Pure section headers and unchanged loader-metadata refusal; no instruction decoding or loading",
              "actual_hia_compiler_processes": 0, "actual_decoder_processes": 0,
              "actual_gate_calls": 0, "actual_subject_loads": 0, "actual_subject_calls": 0,
              "actual_guest_executions": 0}
    mult_adapter_evidence_path = OUTPUT / "mult-shift-adapter-model-evidence.json"
    static.write_json(mult_adapter_evidence_path, mult_adapter_tests.EVIDENCE)
    mult_adapter_evidence_raw = mult_adapter_evidence_path.read_bytes()
    report.update({
        "source_revision": "clock-mult-shift-native-integration-source-r1",
        "current_native_git": MULT_NATIVE_GIT,
        "current_launcher_git": MULT_LAUNCHER_GIT,
        "current_static_git": THREE_STATIC_GIT,
        "retained_prior_shared_methods": 78,
        "retained_prior_shared_methods_whole": 76,
        "prior_shared_methods_extended_by_explicit_parent_restoration": 2,
        "retained_prior_cyc2ns_adapter_controls_whole": 14,
        "prior_cyc2ns_adapter_controls_reexecuted": 14,
        "new_mult_shift_integration_controls": 12,
        "new_mult_shift_adapter_controls": 14,
        "mult_shift_original_source24_reexecuted": False,
        "mult_shift_corpus_vectors": 2178 if result.wasSuccessful() else None,
        "mult_shift_synthetic_observer": MULT_SYNTHETIC_EVIDENCE,
        "mult_shift_adapter_evidence": {
            "path": str(mult_adapter_evidence_path), "bytes": len(mult_adapter_evidence_raw),
            "sha256": static.sha(mult_adapter_evidence_raw),
            "git_blob": static.git_blob(mult_adapter_evidence_raw),
            "mode": stat.S_IMODE(mult_adapter_evidence_path.stat().st_mode)},
        "mult_shift_adapter_output": {"previous": previous_mult_adapter_output,
                                      "active": str(mult_adapter_output)},
        "mult_shift_actual_native_calls": 0,
        "mult_shift_native_plan_calls": 17424,
        "mult_shift_native_plan_journal_events": 34848,
        "mult_shift_native_plan_alignments": list(range(8)),
        "mult_shift_native_plan_complete_root_span_bytes": 1319208,
        "mult_shift_source_pins": MULT_SOURCE_PINS,
        "mult_shift_prior_control_parent": MULT_CONTROL_PARENT_GIT,
        "current_candidate_control_scope": (
            "Previous 92 controls retained, including 76 byte-identical shared methods, two "
            "explicit full-parent restoration extensions, and 14 unchanged cyc2ns adapter methods; "
            "12 new current mult_shift controls and 14 independent adapter methods. "
            "All observation records are synthetic integer-model records, not native calls."),
        "source_scope": (
            "Explicit union of the previous 144 control inputs, original 24 mult_shift sources, "
            "new adapter/controls/doc and two complete parent fixtures. No complete generic or "
            "launcher module import; named pure value/data/filesystem functions only. "
            "Original source24 is not rerun. Future native source closure remains to be measured."),
    })
    report.update({
        "source_revision": "clocksource-limits-native-integration-source-r1",
        "current_native_git": LIMITS_NATIVE_GIT, "current_launcher_git": LIMITS_LAUNCHER_GIT,
        "current_static_git": THREE_STATIC_GIT,
        "retained_prior_shared_methods": 90, "retained_prior_shared_methods_whole": 88,
        "prior_shared_methods_extended_by_explicit_parent_restoration": 2,
        "retained_adapter_methods": 28, "new_limits_integration_controls": 12,
        "limits_original_source26_reexecuted": False,
        "limits_independent_adapter14_reexecuted": False,
        "limits_independent_adapter14_report": "c50808a1593b0404fe136fdd30e1251a0584a2e8",
        "limits_independent_adapter14_original_records": "6a7d4362e8e787507feded809bf15a680632b935",
        "limits_corpus_vectors": 4910 if result.wasSuccessful() else None,
        "limits_synthetic_observer": LIMITS_SYNTHETIC_EVIDENCE,
        "limits_actual_native_calls": 0, "limits_native_plan_calls": 39280,
        "limits_native_plan_journal_events": 78560,
        "limits_native_plan_alignments": list(range(8)),
        "limits_native_plan_mutable_view_calls": 37344,
        "limits_native_plan_scalar_repetitions_without_alignment_credit": 1936,
        "limits_native_plan_complete_root_span_bytes": 3119216,
        "limits_source_pins": LIMITS_SOURCE_PINS,
        "limits_prior_control_parent": LIMITS_CONTROL_PARENT_GIT,
        "current_candidate_control_scope": (
            "Previous 118 controls retained: 88 whole shared methods, two explicit full-parent "
            "Make/launcher restorations, and 28 unchanged earlier adapter methods. "
            "Twelve new current limits checks include 39280 synthetic observations; "
            "1936 scalar repetitions give no memory-alignment credit. Zero native calls."),
        "source_scope": (
            "Explicit 196-path union of prior 163 controls, original 28 limits sources, three frozen "
            "limits adapter/model files,new integration doc and two full parent fixtures. "
            "No complete native/launcher import; named pure functions and independent models only. "
            "Original limits 26 and independent adapter 14 are not rerun; future native closure is separate."),
    })
    report.update({
        "source_revision": "clockevent-native-integration-source-r1",
        "current_native_git": CLOCKEVENT_NATIVE_GIT, "current_launcher_git": CLOCKEVENT_LAUNCHER_GIT,
        "current_static_git": THREE_STATIC_GIT,
        "retained_prior_shared_methods": 102, "retained_prior_shared_methods_whole": 99,
        "prior_shared_methods_extended_by_explicit_parent_restoration": 3,
        "retained_adapter_methods": 28, "new_clockevent_integration_controls": 12,
        "clockevent_original_source19_reexecuted": False,
        "clockevent_independent_adapter16_reexecuted": False,
        "clockevent_independent_adapter16_report": "fcc93c6e9c92015ecec66f28f696ee615d242dd8",
        "clockevent_independent_adapter16_original_records": "4a913cb1a632689b564f59bb9cc7765dae68c6df",
        "clockevent_corpus_vectors": 7278 if result.wasSuccessful() else None,
        "clockevent_synthetic_observer": CLOCKEVENT_SYNTHETIC_EVIDENCE,
        "clockevent_actual_native_calls": 0, "clockevent_native_plan_calls": 58224,
        "clockevent_native_plan_journal_events": 116448,
        "clockevent_native_plan_alignments": list(range(8)),
        "clockevent_native_plan_complete_root_span_bytes": 4862216,
        "clockevent_source_pins": CLOCKEVENT_SOURCE_PINS,
        "clockevent_prior_control_parent": CLOCKEVENT_CONTROL_PARENT_GIT,
        "current_candidate_control_scope": (
            "Previous130 retained:99 whole shared methods,three explicit full-parent restorations,"
            "28 unchanged earlier adapter methods. Twelve current clockevent checks include58224"
            "complete synthetic observations, never native calls."),
        "source_scope": (
            "Explicit217-path union of prior196 and all29 frozen clockevent adapter sources,"
            "new guide and two full parent data fixtures. No complete native/launcher import;"
            "named pure functions and independent models only. Original clockevent19/adapter16"
            "are not rerun. Future native build closure is separate."),
    })
    report.update({
        "source_revision": "nsecs-to-jiffies-hz-native-integration-source-r1",
        "current_native_git": NSECS_NATIVE_GIT, "current_launcher_git": NSECS_LAUNCHER_GIT,
        "current_static_git": THREE_STATIC_GIT,
        "retained_prior_shared_methods": 114, "retained_prior_shared_methods_whole": 111,
        "prior_shared_methods_extended_by_explicit_parent_restoration": 3,
        "retained_adapter_methods": 28, "new_nsecs_integration_controls": 12,
        "nsecs_original_source21_reexecuted": False,
        "nsecs_independent_adapter16_reexecuted": False,
        "nsecs_original_source21_report": "a64b8a58603cb16334f27d2feae21772c6913be2",
        "nsecs_independent_adapter16_report": "50f20601c23ed9903efc76d10f35fbce1d5120d0",
        "nsecs_corpus_vectors": 14828 if result.wasSuccessful() else None,
        "nsecs_synthetic_observer": NSECS_SYNTHETIC_EVIDENCE,
        "nsecs_actual_native_calls": 0, "nsecs_native_plan_calls": 118624,
        "nsecs_native_plan_journal_events": 237248,
        "nsecs_native_plan_alignments": list(range(8)),
        "nsecs_native_plan_complete_root_span_bytes": 8960048,
        "nsecs_source_pins": NSECS_SOURCE_PINS,
        "nsecs_prior_control_parent": NSECS_CONTROL_PARENT_GIT,
        "current_candidate_control_scope": (
            "Previous142 controls retained:111 whole shared methods,three explicit full-parent "
            "restorations,and28 unchanged earlier adapter methods. Twelve current supplied-HZ "
            "nsecs checks include118624 complete synthetic observations,never native calls."),
        "source_scope": (
            "Explicit240-path union of prior217 and all31 frozen nsecs adapter sources,"
            "new guide and two full parent data fixtures. No complete native/launcher import;"
            "named pure functions and independent models only. Original nsecs21/adapter16 "
            "are not rerun. Future native build closure is separate."),
    })
    report.update({
        "source_revision": "jiffies64-to-units-hz-native-integration-source-r2",
        "current_native_git": UNITS_NATIVE_GIT,
        "current_launcher_git": UNITS_LAUNCHER_GIT,
        "current_static_git": THREE_STATIC_GIT,
        "retained_prior_shared_methods": 126,
        "retained_prior_shared_methods_whole": 123,
        "prior_shared_methods_extended_by_explicit_parent_restoration": 3,
        "retained_adapter_methods": 28,
        "new_jiffies64_units_integration_controls": 15,
        "units_original_source24_reexecuted": False,
        "units_independent_adapter16_reexecuted": False,
        "units_original_source24_report": "4b3b37327e0ba602d5070317e0bc2c51bd021417",
        "units_independent_adapter16_report": "48c42b66c2cfbcd271b344f1bc5956e5b2919ed2",
        "units_corpus_vectors": 27122 if result.wasSuccessful() else None,
        "units_synthetic_observer": UNITS_SYNTHETIC_EVIDENCE,
        "units_actual_native_calls": 0,
        "units_native_plan_calls": 216976,
        "units_native_plan_journal_events": 433952,
        "units_native_plan_alignments": list(range(8)),
        "units_native_plan_complete_root_span_bytes": 16386936,
        "units_source_pins": UNITS_SOURCE_PINS,
        "units_prior_control_parent": UNITS_CONTROL_PARENT_GIT,
        "shared_native_component_count": 19,
        "units_ci_matrix_configured": True,
        "units_ci_job_observed": False,
        "units_launcher_source_inputs": 28,
        "units_launcher_original_lists": 7,
        "units_launcher_source_tests": 24,
        "current_candidate_control_scope": (
            "All previous154 controls retained:123 whole shared methods,three exact whole-parent "
            "restoration extensions,and28 unchanged earlier adapter methods. Fifteen new current "
            "units checks include216976 full synthetic observations,never native calls."),
        "source_scope": (
            "Exact union of prior240 control paths,33 immutable units source/adapter functional "
            "inputs,new guide,and complete prior control/launcher fixtures. Actual unique input count is "
            "measured from the union. No complete native/launcher import; named pure functions "
            "and independent integer models only. Original units24/adapter16 are not rerun. "
            "Full launcher/Make/workflow source wiring is checked without dispatch or original suite replay. "
            "Compiler/gate/stack/loader paths remain unchanged."),
    })
    static.write_json(OUTPUT / "report.json", report)
    print(json.dumps({key: report[key] for key in ("status", "tests", "failures", "errors")}, sort_keys=True))
    raise SystemExit(0 if result.wasSuccessful() else 1)


if __name__ == "__main__":
    main()
