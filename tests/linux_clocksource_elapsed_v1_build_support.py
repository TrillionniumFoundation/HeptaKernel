#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build one fixed three-object supplied-value composition; do not load its subject."""
from __future__ import annotations
import argparse, ast, hashlib, io, json, locale, os, re, shutil, struct, subprocess, sys, time, traceback
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
if sys.flags.optimize or not __debug__:
    raise SystemExit("Assertions required")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import author_linux_clocksource_elapsed_v1 as author
import bootstrap_hia_link_disjoint as disjoint
import check_disk_init_boot_stack as stack
import hia_view_prelink24 as prelink24
import hia_ordinary_elf as ordinary_elf
from hia_object_snapshot import sealed_objects, verify_originals
from hia_link_scalar_support import elf, gate_call as original_gate_call
from hia_link_views_support import abi_records, bundle

SCHEMA = "heptakernel.linux-clocksource-elapsed-v1-ordinary-build.v1"
LINK_SCHEMA = "heptakernel.linux-clocksource-elapsed-v1-static-link.v1"
SAVED_SCHEMA = "heptakernel.linux-clocksource-elapsed-v1-build-readback.v1"
ENTRY = "native_linux_clocksource_elapsed_v1"
DELTA = "native_linux_clocksource_delta_v1"
CYC = "native_linux_clocksource_cyc2ns_v1"
LINK_ORDER = ("delta", "cyc2ns", "elapsed")
EXPORTS = (ENTRY, DELTA, CYC)
ROLE_EXPORTS = {"delta": (DELTA,), "cyc2ns": (CYC,), "elapsed": (ENTRY,)}
ROLE_IMPORT_SITES = {"delta": [], "cyc2ns": [], "elapsed": [DELTA, CYC]}
ROLE_RECORDS = {
    "delta": [[DELTA, 2, [1, 1, 1, 1], 1, 0, 4, 0, 1]],
    "cyc2ns": [[CYC, 2, [1, 1, 1, 7], 1, 12, 5, 0, 1]],
    "elapsed": [[ENTRY, 2, [6, 7], 1, 14, 4, 0, 1],
                [DELTA, 1, [1, 1, 1, 1], 1, 0, 4, 1, 1],
                [CYC, 1, [1, 1, 1, 7], 1, 12, 5, 1, 1]],
}
ROLE_SOURCES = {role: ROOT / ("src/linux_clocksource_" + role + "_v1.hepta") for role in LINK_ORDER}
ROLE_ABIS = {role: ROOT / ("compatibility/native-linux-clocksource-" + role + "-v1-abi.json") for role in LINK_ORDER}
PARENT = "tests/linux_time64_values_v1_build_support.py"
PARENT_GIT = "bd56ecc9972c443d7f9ef1bb3a0598a456580b24"
NATIVE_PARENT = "tests/fixtures/linux_clocksource_elapsed_v1/native.5ac8.py.txt"
NATIVE_PARENT_GIT = "5ac8c33b60b2685c8d5c82cca8d61e1be58ab277"
STATIC_PARENT = "tests/fixtures/linux_clocksource_elapsed_v1/static.8ee2.py.txt"
STATIC_PARENT_GIT = "8ee2dcae191015a71a8301a4559e853da09a16a6"
COPIED_FUNCTIONS = (
    "sha", "identity", "write_json", "mode", "python_function_bytes",
    "qualify_core", "qualifier_paths", "qualifications", "snapshot_sources",
    "verify_sources", "output_modes", "execution_records", "inspect_object",
    "text_bindings", "measure_stack", "command", "files", "local_imports",
)
DERIVED_FUNCTIONS = ("admit_and_link_static", "measure_stack_saved")
ADMISSION_EDIT = (
    "command('subject-link',[tools['ld']['path'],'-shared','--no-undefined','-Bsymbolic',",
    "command('subject-link',[tools['ld']['path'],'-shared','--no-undefined','-Bsymbolic','--hash-style=gnu',",
)
NEW_FILES = (
    "tests/linux_clocksource_elapsed_v1_build_support.py",
    "tests/linux_clocksource_elapsed_v1_native.py",
    "tests/test_linux_clocksource_elapsed_v1_native.py",
    "docs/native-linux-clocksource-elapsed-v1-native.md",
    NATIVE_PARENT, STATIC_PARENT,
)
HELPER_PINS = {
    "tools/bootstrap_hia_link_disjoint.py": "97df19ed108c05c8c265b339f2b818577e0eeda7f9c92641ad088bb3bcfdf8c5",
    "tools/check_disk_init_boot_stack.py": "5a91d2da50399ad05544a6dc4bb3982d6e9255ecf958be374f3b9f6fe840b0bb",
    "tools/hia_view_prelink24.py": "f4574382e8f79292fbc56a7a5b670057869fd61adc36cc47706cfc72b3f03872",
    "tools/hia_object_snapshot.py": "2691a290e8f94dfda828359650fbfb0ed6f7a1c590e5050cf6881e49d492df09",
    "tests/hia_link_scalar_support.py": "a2f723e13d85bb2bcde1e259cfce0cbbaa7e81c785eae24c1e6f73b0e6ee02c7",
    "tests/hia_link_views_support.py": "cc04bf8763a7c11aeaa4b9e7ef59e5c42d3ac9a066c28e1a0a2780afe2f7e455",
    "tools/hia_ordinary_elf.py": "af0b46dbc5b99d48ee18d392a653214bbdfee30ebf3fd1ea124c0132d0d4d567",
}
SOURCE_PINS = json.loads("{\"compatibility/hia-link-disjoint-toolchain-lock.json\":{\"bytes\":4436,\"git_blob\":\"a4b8a2a59ba99c11187cd93c8b0ca402088cd28f\",\"mode\":420,\"sha256\":\"c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04\"},\"compatibility/native-linux-clocksource-cyc2ns-v1-abi.json\":{\"bytes\":2973,\"git_blob\":\"bb6b38d8b9ecb3ebb8f195247ce8ba5a63d53500\",\"mode\":420,\"sha256\":\"bed9b165a1c7ca5e3105d56f7239d6a3ddb829426d9e7e2d09b589cdce4a4150\"},\"compatibility/native-linux-clocksource-cyc2ns-v1-linux-source-lock.json\":{\"bytes\":5298,\"git_blob\":\"9de6dd9520106f10184076fedc438be8d8f197f5\",\"mode\":420,\"sha256\":\"343a88812d559157e098a84ea0af85ebce3179e8f7f2ab6db3786bdce74cb14c\"},\"compatibility/native-linux-clocksource-delta-v1-abi.json\":{\"bytes\":1958,\"git_blob\":\"b5236dfdd598d39976c6779da83df2c9500edcc8\",\"mode\":420,\"sha256\":\"84573af68ef30e0cec5a2a32e6cdbe562c8560554c152f68ebcb00a877922ac1\"},\"compatibility/native-linux-clocksource-delta-v1-linux-source-lock.json\":{\"bytes\":5296,\"git_blob\":\"c9601754106462255eb62f87aa3526e45b4e1ca5\",\"mode\":420,\"sha256\":\"9b750b830970bef7435ca2bbbf8b08d0bf157339e5fec87031f22692622fde33\"},\"compatibility/native-linux-clocksource-elapsed-v1-abi.json\":{\"bytes\":3463,\"git_blob\":\"87b06a4c19eea47222a85f939caa1090bc1de2e0\",\"mode\":420,\"sha256\":\"c824f89035e8575dd1ebd8ea351e720e61212500418d30840caee11f02e670fb\"},\"compatibility/native-linux-clocksource-elapsed-v1-linux-source-lock.json\":{\"bytes\":5080,\"git_blob\":\"f956a17ff3c3e85f70b13712f18b9cac3f558ad9\",\"mode\":420,\"sha256\":\"207092b0688cf6a9973a4a680d22eaff4ef5cc77f0403c5e484f23a41c5bb844\"},\"docs/native-linux-clocksource-elapsed-v1.md\":{\"bytes\":2932,\"git_blob\":\"84211f784787fde4014d50f7bab053024a851910\",\"mode\":420,\"sha256\":\"d7736676aef146aa17546cc687364fec0a55fbfae85f65fc9d997c68ae01b0c7\"},\"src/linux_clocksource_cyc2ns_v1.hepta\":{\"bytes\":3211,\"git_blob\":\"e750186f18bfbd4c9b5db7e8a6991291c17f4e3e\",\"mode\":420,\"sha256\":\"9bf22d6e01e0fc6b70f6c8f1b9ef84989212a9b5bf7f1dcdcce7cd652bfdaec6\"},\"src/linux_clocksource_delta_v1.hepta\":{\"bytes\":546,\"git_blob\":\"8d8d4ee7d3db4efe763b5f53ae9567dbccfdb3e7\",\"mode\":420,\"sha256\":\"7ecf689a3ca07103c61ffcf28ec084d24f23cf8e78c908f5a279c04f64c2b83f\"},\"src/linux_clocksource_elapsed_v1.hepta\":{\"bytes\":4569,\"git_blob\":\"d5c51c35b7a98ca703e5a6c51674e6ac62e4b2c2\",\"mode\":420,\"sha256\":\"dfaef9422151c2193930d23e1fcb576e7174eb65b783ade2e8190591fe35a715\"},\"tests/linux_clocksource_cyc2ns_v1_cases.py\":{\"bytes\":2777,\"git_blob\":\"ac782f53bba52ea87aa9e17e00136189eead2cd7\",\"mode\":420,\"sha256\":\"91b257542cd6a6571185f8399fb39f9c871837acee6b4a70146d98c7b5bad6b9\"},\"tests/linux_clocksource_cyc2ns_v1_reference.py\":{\"bytes\":1494,\"git_blob\":\"2b2b75b8ad445206f80c24199ac2b85fd0a4c5c3\",\"mode\":420,\"sha256\":\"c44ada1071d18ce5e3ef03c1dd4abb05eced3a742fda0ab2cbf3f432cd8aa531\"},\"tests/linux_clocksource_cyc2ns_v1_text.py\":{\"bytes\":13476,\"git_blob\":\"eb5c47d4fda3972517bf62c676fcf30f2bc0f705\",\"mode\":420,\"sha256\":\"11197b8afd8f6808f70814048968fc4f294ba4065e7e9ae6c8af6434395cc5c3\"},\"tests/linux_clocksource_delta_v1_cases.py\":{\"bytes\":1864,\"git_blob\":\"2cbe7b5c86b66044911662cb73d16446f5126470\",\"mode\":420,\"sha256\":\"32ce5a75e11dd10e60faaf203bcb97f9c263ecf9b9c22c11eccc80426f811f74\"},\"tests/linux_clocksource_delta_v1_reference.py\":{\"bytes\":1122,\"git_blob\":\"d20a66b077da20b0ca88f1848b89494cf1679cb1\",\"mode\":420,\"sha256\":\"eab108bd4b6373f16a4d92ddadf8a500faeacd3162cffd252bab83b55e73a07b\"},\"tests/linux_clocksource_delta_v1_text.py\":{\"bytes\":10576,\"git_blob\":\"898281b8e0fa1b658c305a270a4d57895ebd4b12\",\"mode\":420,\"sha256\":\"f220c5fa5038b0608c516ea14549bebf284ffcc69775be6c7fdcb13835a8266e\"},\"tests/linux_clocksource_elapsed_v1_cases.py\":{\"bytes\":2278,\"git_blob\":\"f6c5b1a7912229d036f64ead9189ecf0f901ca7a\",\"mode\":420,\"sha256\":\"405fbf88bb6af02faf3603cf3233b040bfd0a9294ec8ed26de7ac03d3f6d3aac\"},\"tests/linux_clocksource_elapsed_v1_reference.py\":{\"bytes\":1749,\"git_blob\":\"68808b17e11205aa9c467d9b460e9f46db60bf6e\",\"mode\":420,\"sha256\":\"b61815bd1a496e6584d424d45a33618ece0c50c6cff01ff83df59b5c4dfb67b6\"},\"tests/linux_clocksource_elapsed_v1_text.py\":{\"bytes\":14560,\"git_blob\":\"1cc935dddcc8be71bddf7185ae1ab70329eb7007\",\"mode\":420,\"sha256\":\"e75fccfe1b85bc8dc374f37456ec153ab8c9791a7e3f5cb7cd0ce21f43355306\"},\"tests/linux_reference/clocksource_cyc2ns_locked/include/linux/clocksource.h\":{\"bytes\":11900,\"git_blob\":\"283d7297aa79bf48aafa4c21b3b178f491963c56\",\"mode\":420,\"sha256\":\"1ee6bfd650f9a7daa0fd566336860a525338046eb9ffa46ebc5762dbf8ce4d97\"},\"tests/linux_reference/clocksource_delta_locked/kernel/time/timekeeping_internal.h\":{\"bytes\":1579,\"git_blob\":\"6d719b8e5ea2d5516948ddb1ac3bba291b50b8ba\",\"mode\":420,\"sha256\":\"191768f481fb5bbf1ca6e146332e8fdd80df3a0fa0d7185b8f370d4b23b50b83\"},\"tests/linux_reference/ktime_units_locked/arch/x86/include/uapi/asm/bitsperlong.h\":{\"bytes\":321,\"git_blob\":\"5d72c84588388793d0d54a21b8252c48af3347d6\",\"mode\":420,\"sha256\":\"8ef5efeb3f25ae47ce03ba892f5caf77631b1257715fc12de72c21e61db17e43\"},\"tests/linux_reference/ktime_units_locked/include/asm-generic/bitsperlong.h\":{\"bytes\":1466,\"git_blob\":\"90e8aeebfd2f46bdbdced5651ada7cf7c521e3e0\",\"mode\":420,\"sha256\":\"58688a0731af94e310110556ea672760474e07745ec38fb5d5217cccbe5b2f7b\"},\"tests/linux_reference/ktime_units_locked/include/asm-generic/int-ll64.h\":{\"bytes\":863,\"git_blob\":\"a248545f1e18ca3919a3971fa2df23ec09194807\",\"mode\":420,\"sha256\":\"6adf196af7b0af7c4175e8c749f2acfcda2ffb59b926bb6b665182b0d6d6720a\"},\"tests/linux_reference/ktime_units_locked/include/linux/types.h\":{\"bytes\":7039,\"git_blob\":\"53e0adca4b9fb516e5b7bbcaadeced855fa567b2\",\"mode\":420,\"sha256\":\"d3870af29e62be164368398d5bd0a359ad93e4c1c9ee68ba0b6a5b3757e611b6\"},\"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/bitsperlong.h\":{\"bytes\":1107,\"git_blob\":\"fadb3f857f2855db40dca88333d977e6a51b4c11\",\"mode\":420,\"sha256\":\"fa25db88dc972820b72f8baf9cea6f39ca7f5bd0cf39182089409f6676fa90b6\"},\"tests/linux_reference/ktime_units_locked/include/uapi/asm-generic/int-ll64.h\":{\"bytes\":879,\"git_blob\":\"1ed06964257c384b9a8cb0df90a650d043f8f232\",\"mode\":420,\"sha256\":\"faca16150492e943a43c83e6b3069531dd498ef15dc612fb2051b88f7da83afc\"},\"tests/linux_reference/ktime_units_locked/include/uapi/linux/types.h\":{\"bytes\":2035,\"git_blob\":\"48b933938877d95d6c2a412ed2d7b2e62ace2797\",\"mode\":420,\"sha256\":\"f22c5bf977c0bb939577ce7aaa3f69c74e2f5cfa4cd42ff6fb768ce119c9c6fd\"},\"tests/test_linux_clocksource_elapsed_v1.py\":{\"bytes\":15571,\"git_blob\":\"22aba94994d07af0ba684fb2493f5cfacbae69e8\",\"mode\":420,\"sha256\":\"e9aaa3a27e404fdd54730ddc704df0c8c274bb3634ed95096d0303c52bc543c4\"},\"tools/author_linux_clocksource_elapsed_v1.py\":{\"bytes\":18953,\"git_blob\":\"de5122094f01cc2d22b964fbf7d47d3f4c563d1f\",\"mode\":420,\"sha256\":\"fbe1a87ba31c013a520d76e55f50bc930d0c754c86dbdda7bd3a353900f37c77\"}}")

unified = SimpleNamespace(
    sealed_objects=sealed_objects, verify_originals=verify_originals,
    load_unified_gate=prelink24.load_gate, bundle=bundle, gate_call=original_gate_call,
    UNIFIED_GATE_SOURCE=prelink24.SOURCE, UNIFIED_GATE_LOCK=prelink24.LOCK_PATH,
)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))

def write_json(path, value):
    path = Path(path)
    temporary = path.with_name(path.name + ".new")
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")
    temporary.replace(path)

def mode(path):
    path = Path(path)
    assert path.is_file() and not path.is_symlink(), str(path)
    return path.stat().st_mode & 0o777

def python_function_bytes(raw, name):
    text = raw.decode()
    matches = [n for n in ast.parse(text).body if isinstance(n, ast.FunctionDef) and n.name == name]
    assert len(matches) == 1, name
    return ast.get_source_segment(text, matches[0]).encode()

def qualify_core(core):
    core = Path(core).resolve()
    core_lock = json.loads((ROOT / 'compatibility/hia-toolchain-lock.json').read_bytes())
    assert sha(core.read_bytes()) == core_lock['compiler_sha256']
    original = core.parent / 'bootstrap-report.json'
    receipt = json.loads(original.read_bytes())
    assert receipt['schema'] == 'heptakernel.hia-bootstrap.v1' and receipt['status'] == 'PASS'
    assert receipt['native_compiler_sha256'] == core_lock['compiler_sha256']
    assert receipt['native_compiler_bytes'] == core.stat().st_size
    assert receipt['compiler_source_sha256'] == core_lock['compiler_source_sha256']
    assert receipt['source']['commit'] == core_lock['commit'] and receipt['source']['worktree_clean']
    assert len(receipt['standalone_rebuilds']) == 2
    assert all(r['exit_code'] == 0 and r['sha256'] == core_lock['compiler_sha256']
               for r in receipt['standalone_rebuilds'])
    return dict(core_binary=identity(core), core_original_bootstrap=identity(original), new_bootstraps=0)

def qualifier_paths(compilers):
    core = Path(compilers["core"]["path"])
    directory = Path(compilers["disjoint"]["path"]).parent
    paths = [core, core.parent / "bootstrap-report.json"]
    paths.extend(directory / name for name in ("report.json", "compiler-seed", "compiler",
        "compiler-rebuilt-1", "compiler-rebuilt-2", "candidate/candidate-seed.hepta",
        "candidate/candidate-self.hepta"))
    assert len(paths) == len(set(paths)) == 9
    return paths

def qualifications(compilers):
    assert set(compilers) == {"core", "disjoint"}
    for row in compilers.values():
        assert identity(row["path"]) == row
    core = qualify_core(compilers["core"]["path"])
    directory = Path(compilers["disjoint"]["path"]).parent
    qualified = disjoint.validate_compiler(directory)
    report = json.loads((directory / "report.json").read_bytes())
    declared = {str(p.relative_to(ROOT)) for p in source_paths()}
    assert set(report["source_inputs"]) <= declared
    for name, expected in report["source_inputs"].items():
        assert sha((ROOT / name).read_bytes()) == expected
    return dict(core=core, disjoint=qualified, new_bootstraps=0,
        files={str(p):dict(**identity(p), mode=mode(p)) for p in qualifier_paths(compilers)})

def snapshot_sources(output):
    rows, modes = {}, {}
    for path in source_paths():
        raw = path.read_bytes()
        name = str(path.relative_to(ROOT))
        target = output / "inputs" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
        modes[name] = mode(path)
        target.chmod(modes[name])
        assert target.read_bytes() == path.read_bytes() == raw and mode(target) == mode(path) == modes[name]
        rows[name] = identity(path)
    return rows, modes

def verify_sources(result):
    assert set(result["source_inputs"]) == {str(p.relative_to(ROOT)) for p in source_paths()}
    assert set(result["source_modes"]) == set(result["source_inputs"])
    output = Path(result["output"])
    for name, row in result["source_inputs"].items():
        assert identity(ROOT / name) == row
        assert (output / "inputs" / name).read_bytes() == (ROOT / name).read_bytes()
        assert mode(output / "inputs" / name) == mode(ROOT / name) == result["source_modes"][name]
    assert source_binding() == result["binding"]

def output_modes(output):
    return {str(p.relative_to(output)):mode(p) for p in sorted(output.rglob("*"))
            if p.is_file() and p != output / "report.json"}


def git_blob(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()

def exact_file(path):
    path = Path(path)
    assert path.is_absolute() and path.resolve() == path and not path.is_symlink()
    before = path.lstat()
    assert path.is_file() and before.st_nlink == 1
    raw = path.read_bytes()
    after = path.lstat()
    fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns", "st_mode")
    assert tuple(getattr(before, key) for key in fields) == tuple(getattr(after, key) for key in fields)
    return dict(bytes=len(raw), sha256=sha(raw), git_blob=git_blob(raw), mode=mode(path))

def composition(roles=LINK_ORDER):
    assert tuple(roles) == LINK_ORDER
    assert sum(len(ROLE_RECORDS[role]) for role in roles) == 5
    assert sum(len(ROLE_IMPORT_SITES[role]) for role in roles) == 2
    assert sum(32 + 320 * len(ROLE_RECORDS[role]) for role in roles) == 1696
    names = [name for role in roles for name in ROLE_EXPORTS[role]]
    assert len(names) == len(set(names)) == len(EXPORTS) == 3 and set(names) == set(EXPORTS)
    return dict(roles=list(LINK_ORDER), exports=list(EXPORTS), objects=3, records=5,
                relocations=2, export_count=3, metadata_bytes=1696)

def role_source(role):
    assert role in LINK_ORDER
    return ROLE_SOURCES[role].read_bytes()

def source_binding():
    for name, expected in SOURCE_PINS.items():
        assert exact_file(ROOT / name) == expected, name
    for name, expected in HELPER_PINS.items():
        assert sha((ROOT / name).read_bytes()) == expected, name
    checked = author.check(ROOT)
    assert checked["status"] == "PASS_SOURCE_IDENTITY"
    for role in LINK_ORDER:
        contract = json.loads(ROLE_ABIS[role].read_bytes())
        assert contract["profile"] == "hepta.hia.program.disjoint.v1"
        source = role_source(role)
        assert contract["source"] == str(ROLE_SOURCES[role].relative_to(ROOT))
        assert contract["source_identity"] == dict(bytes=len(source), sha256=sha(source), git_blob=git_blob(source))
        assert source.split(b"\n", 1)[0] == b"hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf"
        records = []
        for row in contract["exports"]:
            records.append([row["name"], 2, row["parameter_codes"], row["result_code"],
                row["effect_mask"], row["scalar_register_words"], 0, row["metadata_contract"]])
        for row in contract["imports"]:
            codes = row["parameter_codes"]
            records.append([row["name"], 1, codes, row["result_code"], row["effect_mask"],
                sum(2 if code in (6, 7) else 1 for code in codes), 1, row["metadata_contract"]])
        assert records == ROLE_RECORDS[role], role
        assert contract["export_count"] == len(ROLE_EXPORTS[role])
        assert contract["import_count"] == len(ROLE_IMPORT_SITES[role])
        counts = contract["source_counts"]
        lines = source.splitlines()
        actual = dict(functions=sum(line.startswith(b"fn ") for line in lines),
                      blocks=sum(line.startswith(b"block ") for line in lines),
                      instructions=sum(line.startswith(b"  ") for line in lines))
        assert counts == actual
        limits = disjoint.load_lock()["link_payload_limits"]
        assert limits == dict(functions=128, blocks=1536, instructions=8192)
        assert all(0 < actual[key] <= limits[key] for key in limits)
    current = Path(__file__).read_bytes()
    parent = (ROOT / PARENT).read_bytes()
    assert git_blob(parent) == PARENT_GIT
    assert git_blob((ROOT / NATIVE_PARENT).read_bytes()) == NATIVE_PARENT_GIT
    assert git_blob((ROOT / STATIC_PARENT).read_bytes()) == STATIC_PARENT_GIT
    copies = {}
    for name in COPIED_FUNCTIONS:
        before, after = python_function_bytes(parent, name), python_function_bytes(current, name)
        assert before == after, name
        copies[name] = dict(bytes=len(before), sha256=sha(before), complete_function_equal=True)
    original = python_function_bytes(parent, "admit_and_link_static").decode()
    derived = python_function_bytes(current, "admit_and_link_static").decode()
    assert original.count(ADMISSION_EDIT[0]) == derived.count(ADMISSION_EDIT[1]) == 1
    assert derived.replace(ADMISSION_EDIT[1], ADMISSION_EDIT[0], 1) == original
    saved = python_function_bytes(current, "measure_stack_saved").decode()
    old = python_function_bytes(parent, "measure_stack").decode()
    changes = (
        ("def measure_stack(library,*,roles=LINK_ORDER,receipt_path=None):",
         "def measure_stack_saved(library,decoder_record,*,roles=LINK_ORDER,receipt_path=None):"),
        ("instructions=stack.decode(section['data'],section['address'],decoder)",
         "instructions=read_saved_decoder(decoder_record,section['data'],section['address'],decoder_id)"),
    )
    for before, after in reversed(changes):
        assert saved.count(after) == 1
        saved = saved.replace(after, before, 1)
    assert saved == old
    native_decode = python_function_bytes((ROOT / NATIVE_PARENT).read_bytes(), "decode_saved")
    assert python_function_bytes(current, "decode_saved") == native_decode
    gate_lock = prelink24.load_lock()
    policy = stack.load_policy()
    assert (policy["minimum_capacity_multiple"], policy["additional_reserve_bytes"]) == (3, 4096)
    result = dict(author=checked, composition=composition(), original_helpers=copies,
        static_admission_inverse=dict(parent_git=PARENT_GIT, changes=1, complete_equal=True,
            change="Use the already admitted GNU-only hash style"),
        saved_stack_inverse=dict(parent_git=PARENT_GIT, changes=2, complete_equal=True),
        decoder_parser=dict(parent_git=NATIVE_PARENT_GIT, complete_function_equal=True),
        prelink_profile=gate_lock["profile"], original_payload_limits=limits,
        source_pins=SOURCE_PINS, subject_execution_qualified=False, supplied_values_only=True,
        default_runtime_adopted=False, full_linux_acceptance="HOLD")
    assert json.loads(json.dumps(result, sort_keys=True)) == result
    return result

def source_paths():
    paths = {ROOT / name for name in SOURCE_PINS}
    paths.update(ROOT / name for name in HELPER_PINS)
    paths.update(ROOT / name for name in NEW_FILES)
    paths.update((ROOT / PARENT, ROOT / NATIVE_PARENT, ROOT / STATIC_PARENT,
                  prelink24.SOURCE, prelink24.LOCK_PATH))
    paths.update(disjoint.input_paths())
    paths.update(stack.source_paths())
    lock = json.loads(prelink24.LOCK_PATH.read_bytes())
    paths.update(ROOT / name for name in lock["preserved_inputs"])
    paths.add(ROOT / lock["compiler_lock"])
    # The three pinned ancestors are data, not roots of the executed import graph.
    paths.update(local_imports({Path(__file__).resolve(),
        ROOT / NEW_FILES[1], ROOT / NEW_FILES[2]}))
    assert all(path.is_file() and path.resolve() == path and path.is_relative_to(ROOT)
               and not path.is_symlink() for path in paths)
    return sorted(paths)

def fresh_output(path, *, excluded=()):
    path = Path(path)
    assert path.is_absolute() and path.resolve() == path
    for root in (ROOT, *(Path(x).resolve() for x in excluded)):
        assert not path.is_relative_to(root) and not root.is_relative_to(path)
    assert not path.exists()
    path.mkdir(parents=True, exist_ok=False, mode=0o700)
    return path

def compile_objects(result, output, compiler):
    directory = output / "objects"
    directory.mkdir()
    for role in LINK_ORDER:
        source = role_source(role)
        input_path = directory / (role + ".hepta")
        input_path.write_bytes(source)
        pair = []
        for index in range(2):
            label = role + ".compile-" + str(index)
            raw = command(result, output, label, [compiler], input_bytes=source,
                          env={"PATH": ""}, timeout=120)
            result["commands"][-1]["stdin"] = identity(input_path)
            pair.append(raw)
        assert pair[0] == pair[1], ("nonidentical compiler outputs", role)
        path = directory / (role + ".o")
        path.write_bytes(pair[0])
        section = elf(pair[0])["sections"][".text"]
        row = dict(path=str(path), object_sha256=sha(pair[0]), source_sha256=sha(source),
            compiler_sha256=sha(Path(compiler).read_bytes()), text_bytes=section["size"],
            text_sha256=sha(section["data"]), empty_PATH_identical_compiles=2,
            abi=abi_records(path))
        inspect_object(row, role)
        result["objects"][role] = row
        write_json(output / "report.json", result)
    return [result["objects"][role] for role in LINK_ORDER]

def inspect_object(row,role):
    raw=Path(row['path']).read_bytes();assert sha(raw)==row['object_sha256']
    assert raw[:6]==b'\x7fELF\x02\x01' and struct.unpack_from('<HHI',raw,16)==(1,62,1)
    parsed=elf(raw);section=parsed['sections']['.text']
    assert (section['size'],sha(section['data']))==(row['text_bytes'],row['text_sha256'])
    exports={name:value for name,value in parsed['symbols'].items() if value['info']==18 and value['section']==section['index']}
    assert role in LINK_ORDER
    wanted_exports=ROLE_EXPORTS[role]
    sites_wanted=ROLE_IMPORT_SITES[role];wanted_imports=set(sites_wanted)
    assert set(exports)==set(wanted_exports)
    for symbol in exports.values():assert 0<=symbol['value']<symbol['value']+symbol['size']<=section['size']
    undefined={name:r for name,r in parsed['symbols'].items() if name and r['section']==0}
    assert set(undefined)==wanted_imports and all(r['info']==18 for r in undefined.values())
    records=abi_records(Path(row['path']));assert records==row['abi']
    expected=ROLE_RECORDS[role]
    assert [[r['name'],r['kind'],r['parameters'],r['result'],r['effects'],r['register_words'],r['calls'],r['contract']] for r in records]==expected
    metadata=parsed['sections']['.hia.abi']
    assert (metadata['type'],metadata['flags'],metadata['alignment'],metadata['size'])==(1,0,8,32+320*len(expected))
    assert metadata['data'][:8]==b'HIALVW01'
    relocation=parsed['sections'].get('.rela.text',dict(size=0,data=b''))
    assert relocation['size']==24*len(sites_wanted)
    assert all(not r['size'] or name=='.rela.text' for name,r in parsed['sections'].items() if r['type'] in (4,9))
    names=[];sites=[]
    for at in range(0,relocation['size'],24):
        offset,info,addend=struct.unpack_from('<QQq',relocation['data'],at)
        assert info&0xffffffff==4 and addend==-4 and 1<=offset and offset+4<=section['size']
        assert section['data'][offset-1]==0xe8 and section['data'][offset:offset+4]==bytes(4)
        symbol=parsed['records'][info>>32];assert symbol['section']==0 and symbol['name'] in wanted_imports
        names.append(symbol['name']);sites.append(offset)
    assert sorted(names)==sorted(sites_wanted) and len(set(sites))==len(sites_wanted)
    assert row['source_sha256']==sha(role_source(role))
    return raw,parsed,exports,records

def text_bindings(rows,library,*,roles=LINK_ORDER):
    spec=composition(roles);roles=spec['roles'];assert len(rows)==spec['objects']
    inspected=[inspect_object(row,role) for role,row in zip(roles,rows,strict=True)]
    linked_raw=Path(library).read_bytes();assert linked_raw[:6]==b'\x7fELF\x02\x01'
    assert struct.unpack_from('<HHI',linked_raw,16)==(3,62,1)
    final=elf(linked_raw);results={};intervals=[];metadata=[]
    assert '.rela.dyn' not in final['sections'] and '.rela.plt' not in final['sections']
    assert not {name for name,row in final['symbols'].items() if name and row['section']==0}
    assert {name for name,row in final['symbols'].items() if row['info']==18 and row['section']==final['sections']['.text']['index']}==set(spec['exports'])
    for role,row,(raw,parsed,exports,records) in zip(roles,rows,inspected,strict=True):
        wanted=ROLE_IMPORT_SITES[role];count=len(wanted)
        section=parsed['sections']['.text'];bases={final['symbols'][name]['value']-s['value'] for name,s in exports.items()}
        assert len(bases)==1;base=bases.pop();expected=bytearray(section['data']);calls=[];names=[]
        relocation=parsed['sections'].get('.rela.text',dict(size=0,data=b''));assert relocation['size']==24*count
        for at in range(0,relocation['size'],24):
            offset,info,addend=struct.unpack_from('<QQq',relocation['data'],at)
            assert info&0xffffffff==4 and addend==-4 and expected[offset-1]==0xe8 and expected[offset:offset+4]==bytes(4)
            target=parsed['records'][info>>32]['name'];assert target in wanted
            destination=final['symbols'][target]['value'];displacement=destination+addend-base-offset
            assert -(1<<31)<=displacement<(1<<31);struct.pack_into('<i',expected,offset,displacement)
            calls.append(dict(offset=offset,target=target,address=destination,displacement=displacement));names.append(target)
        assert sorted(names)==sorted(wanted)
        final_text=final['sections']['.text'];at=base-final_text['address']
        assert 0<=at and at+len(expected)<=final_text['size']
        assert final_text['data'][at:at+len(expected)]==expected
        for name,symbol in exports.items():
            linked=final['symbols'][name];assert linked['info']==18 and linked['size']==symbol['size']
        intervals.append((base,base+len(expected)))
        raw_meta=parsed['sections']['.hia.abi'];assert raw_meta['size']%8==0;metadata.append(raw_meta['data'])
        results[role]=dict(object_sha256=sha(raw),text_base=base,text_bytes=len(expected),
            original_text_sha256=sha(section['data']),linked_text_sha256=sha(expected),relocations=calls,
            exports={name:dict(address=final['symbols'][name]['value'],object_offset=s['value'],bytes=s['size']) for name,s in exports.items()},abi_records=records)
    intervals.sort();assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
    section=final['sections']['.hia.abi'];assert (section['type'],section['flags'],section['alignment'],section['size'])==(1,0,8,spec['metadata_bytes'])
    assert section['data']==b''.join(metadata)
    for role in set(roles)&{'e820','reservation'}:
        assert results[role]['original_text_sha256']==results[role]['linked_text_sha256']
    assert sum(len(row['relocations']) for row in results.values())==spec['relocations']
    return dict(objects=results,nonoverlapping_whole_texts=True,complete_original_provider_objects_preserved=True,
        all_declared_exports_preserved=True,complete_export_count=spec['export_count'],only_declared_rel32_changed=True,
        metadata=dict(bytes=spec['metadata_bytes'],sha256=sha(section['data']),alignment=8,explicit_link_order=list(roles),
            record_counts=[len(ROLE_RECORDS[role]) for role in roles],complete_original_sections_concatenated=True,extra_padding_bytes=0),
        linked_file_bytes_only=True,subject_library_loaded=False,
        ordinary_contract=1,mixed_privileged_prelink_claim=False)

def measure_stack(library,*,roles=LINK_ORDER,receipt_path=None):
    """Attempt every declared complete export before rejecting any export bound."""
    spec=composition(roles);library=Path(library).resolve();before=identity(library)
    result=dict(schema='heptakernel.default-task-workspace-memory-stack.v1',status='FAIL',library=before,exports={},
        fixed_stack_bytes=65536,minimum_capacity_multiple=3,additional_reserve_bytes=4096,external_call_return_bytes=8,
        standalone_only=True,full_image_four_stack_proofs_required=True,
        physical_bootstrap_stack_not_proved_here=True,resident_fit_proved=False,subject_entry_calls=0,
        declared_export_count=spec['export_count'],export_analysis_attempts=0,complete_export_count=0,
        all_declared_export_analyses_attempted=False,all_declared_complete_export_graphs_analyzed=False)
    try:
        parsed=elf(library.read_bytes());section=parsed['sections']['.text']
        symbols={name:r['value'] for name,r in parsed['symbols'].items()}
        decoder=Path(shutil.which('objdump') or '').resolve();assert decoder.is_file()
        decoder_id=identity(decoder);policy=stack.load_policy()
        assert (policy['minimum_capacity_multiple'],policy['additional_reserve_bytes'])==(3,4096)
        result.update(checker=identity(Path(stack.__file__)),policy=identity(stack.POLICY),decoder=decoder_id)
        instructions=stack.decode(section['data'],section['address'],decoder)
        for name in spec['exports']:
            row=dict(status='FAIL',complete_graph_analyzed=False,policy_passed=False)
            result['exports'][name]=row;result['export_analysis_attempts']+=1;analyzer=None
            try:
                analyzer=stack.Analyzer(instructions,[(section['address'],section['address']+section['size'])],symbols,-1,65536)
                bound=analyzer.function(symbols[name]);assert bound['return_sites']>0 and not analyzer.handoff_sites
                complete=bound['bytes']+8;required=3*complete+4096
                row.update(export_stack_bytes=bound['bytes'],with_one_call_return_bytes=complete,
                    required_stack_bytes=required,reachable_functions=len(analyzer.functions),
                    critical_chain=bound['chain'],complete_graph_analyzed=True,policy_passed=required<=65536,
                    status='PASS' if required<=65536 else 'FAIL')
                result['complete_export_count']+=1
            except Exception as error:
                row.update(analysis_error=repr(error),analysis_error_type=type(error).__name__)
                if analyzer is not None:
                    row['partial_function_addresses']=sorted(analyzer.functions)
                    row['partial_function_count']=len(analyzer.functions)
            finally:
                if receipt_path is not None:write_json(receipt_path,result)
        analyzed={name:row for name,row in result['exports'].items() if row['complete_graph_analyzed']}
        analysis_failures={name:row for name,row in result['exports'].items() if not row['complete_graph_analyzed']}
        policy_failures={name:row for name,row in analyzed.items() if not row['policy_passed']}
        worst=max(analyzed,key=lambda name:analyzed[name]['required_stack_bytes']) if analyzed else None
        result.update(maximum_export=worst,required_stack_bytes=analyzed[worst]['required_stack_bytes'] if worst else None,
            all_declared_export_analyses_attempted=result['export_analysis_attempts']==spec['export_count'],
            all_declared_complete_export_graphs_analyzed=len(analyzed)==spec['export_count'],
            analysis_failures=analysis_failures,policy_failures=policy_failures,
            aggregate_rejection_after_all_export_attempts=True)
        assert identity(library)==before and identity(decoder)==decoder_id
        assert result['all_declared_export_analyses_attempted']
        assert not analysis_failures and not policy_failures,dict(fixed_stack_bytes=65536,
            minimum_capacity_multiple=3,additional_reserve_bytes=4096,external_call_return_bytes=8,
            analysis_failures=analysis_failures,failing_complete_export_bounds=policy_failures)
        assert result['all_declared_complete_export_graphs_analyzed']
        result['status']='PASS';return result
    except BaseException as error:
        result['error']=repr(error);raise
    finally:
        if receipt_path is not None:write_json(receipt_path,result)

def command(result,output,label,argv,*,input_bytes=None,env=None,timeout=90,pass_fds=()):
    """Record process creation/return separately, including genuine failures."""
    row=dict(label=label,argv=list(map(str,argv)),cwd=str(output),environment=env,
      launch_attempted=True,started=False,returncode=None,timed_out=False)
    result['commands'].append(row);write_json(output/'report.json',result)
    start=time.monotonic();process=None
    try:
        process=subprocess.Popen(row['argv'],cwd=output,env=env,stdin=subprocess.PIPE if input_bytes is not None else subprocess.DEVNULL,
          stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True,pass_fds=pass_fds)
        row['started']=True;write_json(output/'report.json',result)
        try:stdout,stderr=process.communicate(input_bytes,timeout=timeout)
        except subprocess.TimeoutExpired:
            row['timed_out']=True;process.kill();stdout,stderr=process.communicate()
        row['returncode']=process.returncode
        for stream,raw in (('stdout',stdout),('stderr',stderr)):
            p=output/(label+'.'+stream);p.write_bytes(raw);row[stream]=identity(p)
        assert not row['timed_out'] and row['returncode']==0,row
        return stdout
    except BaseException:
        if process is not None and process.poll() is None:
            process.kill();stdout,stderr=process.communicate();row['returncode']=process.returncode
            for stream,raw in (('stdout',stdout),('stderr',stderr)):
                p=output/(label+'.'+stream);p.write_bytes(raw);row[stream]=identity(p)
        raise
    finally:
        row['elapsed_seconds']=time.monotonic()-start;write_json(output/'report.json',result)

def files(output):
    return {str(p.relative_to(output)):identity(p) for p in sorted(output.rglob('*')) if p.is_file() and p!=output/'report.json'}

def local_imports(paths):
 seen=set();pending=list(paths)
 while pending:
  path=Path(pending.pop()).resolve()
  if path in seen:continue
  assert path.is_file() and path.is_relative_to(ROOT),str(path)
  seen.add(path)
  if path.suffix!=".py":continue
  for node in ast.walk(ast.parse(path.read_bytes())):
   names=[]
   if isinstance(node,ast.Import):names=[x.name for x in node.names]
   elif isinstance(node,ast.ImportFrom) and node.module:
    names=[node.module,*(node.module+"."+x.name for x in node.names)]
   for name in names:
    suffix=Path(*name.split(".")).with_suffix(".py")
    for candidate in (ROOT/suffix,ROOT/"tests"/suffix,ROOT/"tools"/suffix):
     if candidate.is_file():pending.append(candidate)
 return seen

@contextmanager
def execution_records(directory, *, compilers=None, gate_directory=None):
    """Observe original helpers; only decoder text conversion is outside them."""
    directory = Path(directory).resolve()
    directory.mkdir(parents=True, exist_ok=False)
    original_run, original_gate = subprocess.run, unified.gate_call
    compiler_set = {r["path"] for r in (compilers or {}).values()}
    tool_names = ("ld", "nm", "objdump") if compilers else ("objdump",)
    tools = {name:identity(Path(shutil.which(name) or "").resolve()) for name in tool_names}
    allowed = compiler_set | {row["path"] for row in tools.values()}
    gate_path = str((Path(gate_directory) / "gate.so").resolve()) if gate_directory else None
    state = dict(schema="heptakernel.time64-execution-observation.v1", status="RUNNING",
        tools=tools, tool_modes={name:mode(row["path"]) for name,row in tools.items()}, process_events=[], run_calls=[], library_loads=[],
        gate_helper_attempts=0, gate_helper_returns=0, actual_native_gate_calls=0,
        subject_library_loads=0, subject_entry_calls=0, privileged_subject_operations=0, guest_executions=0)
    active = [True]
    def flush():
        write_json(directory / "report.json", state)
    def audit(event, args):
        if not active[0]:
            return
        if event == "ctypes.dlopen":
            name = args[0]
            resolved = None if name is None else str(Path(os.fsdecode(name)).resolve())
            assert compilers is not None and resolved in (None, gate_path), ("forbidden library", resolved)
            state["library_loads"].append(resolved)
            flush()
        elif event == "subprocess.Popen":
            executable, argv, cwd, env = args
            executable = os.fsdecode(executable)
            resolved = str(Path(executable if "/" in executable else (shutil.which(executable) or "")).resolve())
            assert resolved in allowed, ("forbidden executable", resolved)
            state["process_events"].append(dict(executable=resolved, argv=list(map(os.fsdecode, argv)),
                cwd=None if cwd is None else os.fsdecode(cwd), environment=env))
            flush()
        elif event in ("os.system", "os.exec", "pty.spawn"):
            raise AssertionError(("forbidden process operation", event))
    sys.addaudithook(audit)
    def logged_run(*args, **kwargs):
        assert len(args) == 1 and isinstance(args[0], (list, tuple))
        argv = list(map(os.fsdecode, args[0]))
        index = len(state["run_calls"])
        prefix = directory / ("run-" + str(index).zfill(3))
        original_input = kwargs.get("input")
        assert original_input is None or isinstance(original_input, bytes)
        (prefix.with_suffix(".stdin")).write_bytes(original_input or b"")
        row = dict(argv=argv, requested_environment=kwargs.get("env"), requested_cwd=kwargs.get("cwd"),
            stdin_kind="explicit-bytes" if original_input is not None else "inherited",
            stdin=identity(prefix.with_suffix(".stdin")), requested_text=bool(kwargs.get("text")),
            requested_check=bool(kwargs.get("check")), timeout_seconds=kwargs.get("timeout"),
            process_started=None, returncode=None, timed_out=False, output_capture_complete=False,
            started_unix=time.time())
        state["run_calls"].append(row)
        write_json(prefix.with_suffix(".command.json"), row)
        actual = dict(kwargs)
        is_decoder = str(Path(argv[0]).resolve()) == tools["objdump"]["path"]
        if is_decoder:
            assert argv[1:9] == ["-D", "-z", "-w", "-b", "binary", "-m", "i386:x86-64", "-M"]
            assert argv[9:11] == ["intel", "--insn-width=16"]
            assert len(argv) == 13 and argv[11].startswith("--adjust-vma=")
            assert kwargs.get("capture_output") is True and kwargs.get("text") is True and kwargs.get("check") is True
            assert kwargs.get("timeout") == 60 and "stdin" not in kwargs and original_input is None
            input_path = Path(argv[-1])
            raw_input = input_path.read_bytes()
            prefix.with_suffix(".input.bin").write_bytes(raw_input)
            row["decoder_input"] = identity(prefix.with_suffix(".input.bin"))
            row["original_decoder_input"] = dict(path=str(input_path), bytes=len(raw_input), sha256=sha(raw_input))
            actual.update(text=False, check=False, input=b"")
            row.update(stdin_kind="explicit-empty-decoder", actual_text=False,
                       byte_stream_capture=True, actual_check=False)
        row["inherited_fds"] = list(kwargs.get("pass_fds", ()))
        write_json(prefix.with_suffix(".command.json"), row)
        def retain(stdout, stderr):
            for label, raw in (("stdout", stdout), ("stderr", stderr)):
                if raw is None:
                    target = kwargs.get(label)
                    assert hasattr(target, "name") and isinstance(target.name, (str, bytes, os.PathLike))
                    raw = Path(target.name).read_bytes()
                assert isinstance(raw, bytes), type(raw)
                destination = prefix.with_suffix("." + label)
                destination.write_bytes(raw)
                row[label] = identity(destination)
        try:
            completed = original_run(argv, **actual)
            row.update(process_started=True, returncode=completed.returncode)
            retain(completed.stdout, completed.stderr)
            if is_decoder:
                assert input_path.read_bytes() == raw_input
            row["output_capture_complete"] = True
            if is_decoder:
                encoding = "utf-8" if sys.flags.utf8_mode else locale.getencoding()
                def text_stream(raw):
                    return io.TextIOWrapper(io.BytesIO(raw), encoding=encoding, errors="strict", newline=None).read()
                stdout, stderr = text_stream(completed.stdout), text_stream(completed.stderr)
                if completed.returncode:
                    raise subprocess.CalledProcessError(completed.returncode, argv, output=stdout, stderr=stderr)
                return subprocess.CompletedProcess(argv, completed.returncode, stdout, stderr)
            return completed
        except BaseException as error:
            row["error"] = repr(error)
            if isinstance(error, subprocess.TimeoutExpired):
                row.update(process_started=True, timed_out=True)
                retain(error.output or b"", error.stderr or b"")
            elif isinstance(error, FileNotFoundError):
                row["process_started"] = False
                retain(b"", b"")
            elif isinstance(error, subprocess.CalledProcessError) and not row["output_capture_complete"]:
                row.update(process_started=True, returncode=error.returncode)
                retain(error.output or b"", error.stderr or b"")
                row["output_capture_complete"] = True
            raise
        finally:
            row["finished_unix"] = time.time()
            write_json(prefix.with_suffix(".status.json"), row)
            flush()
    def observed_gate(*args):
        state["gate_helper_attempts"] += 1
        state["actual_native_gate_calls"] = None
        flush()
        result = original_gate(*args)
        state["gate_helper_returns"] += 1
        state["actual_native_gate_calls"] = state["gate_helper_returns"]
        state["last_gate_code"] = result[0]
        flush()
        return result
    subprocess.run, unified.gate_call = logged_run, observed_gate
    flush()
    try:
        yield state
        state["status"] = "PASS"
    except BaseException as error:
        state.update(status="FAIL", error=repr(error), traceback=traceback.format_exc())
        raise
    finally:
        subprocess.run, unified.gate_call = original_run, original_gate
        active[0] = False
        known_decoders = sum(r["process_started"] is True and "decoder_input" in r for r in state["run_calls"])
        unknown_decoders = sum(r["process_started"] is None and "decoder_input" in r for r in state["run_calls"])
        state["actual_decoder_processes"] = known_decoders if not unknown_decoders else None
        state["decoder_process_count_bounds"] = [known_decoders, known_decoders + unknown_decoders]
        state["unknown_run_starts"] = sum(r["process_started"] is None for r in state["run_calls"])
        state["tool_bytes_unchanged"] = all(identity(row["path"]) == row and mode(row["path"]) == state["tool_modes"][name]
            for name,row in tools.items())
        flush()

def admit_and_link_static(core_compiler,output,rows,*,roles=LINK_ORDER):
    """Run the unchanged cap24 gate, then link subject bytes without loading them.

    The published gate retains its existing native loader and execution. Only
    the explicitly enumerated one- or three-object subjects use this static-only link; no CDLL is constructed
    for their library and no subject export is exposed to a host caller.
    """
    spec=composition(roles);roles=spec['roles']
    output=Path(output).resolve();paths=[Path(row['path']) for row in rows]
    hashes=[row['object_sha256'] for row in rows];assert len(paths)==spec['objects']
    tools={}
    for name in ('ld','nm'):
        executable=shutil.which(name);assert executable,name
        tools[name]=identity(Path(executable).resolve())
    attempt=dict(schema=LINK_SCHEMA,status='FAIL',
        tools=tools,commands=[],subject_library_loaded=False,subject_entry_calls=0)
    def command(label,arguments,*,pass_fds=()):
        stdout=output/(label+'.stdout');stderr=output/(label+'.stderr')
        with stdout.open('xb') as out,stderr.open('xb') as err:
            result=subprocess.run(arguments,stdout=out,stderr=err,timeout=60,pass_fds=pass_fds)
        row=dict(label=label,arguments=arguments,returncode=result.returncode,
            stdout=identity(stdout),stderr=identity(stderr))
        attempt['commands'].append(row)
        write_json(output/'static-link-report.json',attempt)
        assert result.returncode==0,row
        return stdout.read_bytes()
    try:
        with unified.sealed_objects(paths,hashes) as snapshot:
            gate_library,gate,receipt=unified.load_unified_gate(output,core_compiler)
            assert (receipt['object_capacity'],receipt['output_bytes'])==(24,256)
            payload=unified.bundle(snapshot['payloads']);(output/'bundle.bin').write_bytes(payload)
            code,answer,workspace=unified.gate_call(gate,payload)
            (output/'gate-output.bin').write_bytes(answer);(output/'gate-workspace.bin').write_bytes(workspace)
            assert code==0 and answer[:8]==b'HIALVO01',(code,answer.hex())
            records=[record for path in snapshot['paths'] for record in abi_records(path)]
            relocations=sum(elf(raw)['sections'].get('.rela.text',dict(size=0))['size']//24 for raw in snapshot['payloads'])
            assert struct.unpack_from('<3Q',answer,8)==(len(rows),len(records),relocations)==(spec['objects'],spec['records'],spec['relocations'])
            order=list(struct.unpack_from('<'+str(len(rows))+'Q',answer,32));assert sorted(order)==list(range(len(rows)))
            assert len(answer)==256 and answer[32+8*len(rows):]==bytes(224-8*len(rows))
            assert all(row['contract']==1 and row['register_words']<=6 for row in records)
            unified.verify_originals(paths,snapshot['payloads'])
            linked_dir=output/'linked';linked_dir.mkdir()
            shared=linked_dir/(spec['exports'][0]+'.so')
            command('subject-link',[tools['ld']['path'],'-shared','--no-undefined','-Bsymbolic','--hash-style=gnu',
                '-z','noexecstack','-o',str(shared),*map(str,snapshot['paths'])],
                pass_fds=snapshot['descriptors'])
            assert command('subject-undefined-symbols',[tools['nm']['path'],'-u',str(shared)]).strip()==b''
            raw=shared.read_bytes();assert raw[:6]==b'\x7fELF\x02\x01'
            assert struct.unpack_from('<HHI',raw,16)==(3,62,1)
            final=elf(raw);assert '.rela.dyn' not in final['sections'] and '.rela.plt' not in final['sections']
            binding=text_bindings(rows,shared,roles=roles)
            unified.verify_originals(paths,snapshot['payloads'])
            for row in tools.values():assert identity(row['path'])==row
            linked=dict(path=str(shared),shared_sha256=sha(raw),
                admitted_objects_match_linked_objects=True,complete_linked_text_unchanged=True,
                subject_library_loaded=False,subject_entry_calls=0,undefined_symbols=[],
                bindings=[binding['objects'][name] for name in roles])
            prelink=dict(code=code,objects=spec['objects'],records=spec['records'],relocations=spec['relocations'],order=order,native_gate=receipt,
                profile=receipt['profile'],object_capacity=24,output_bytes=256,selected_by_object_count=True,
                input_sha256=sha(payload),output_sha256=sha(answer),workspace_sha256=sha(workspace),
                complete_readonly_input_unchanged=True,immutable_link_inputs=True,
                admitted_object_sha256=snapshot['sha256'],linux_memfd_seals=snapshot['seals'])
        attempt.update(status='STATIC_LINKED',prelink=prelink,linked=linked)
        return dict(prelink=prelink,linked=linked)
    except BaseException as error:
        attempt['error']=repr(error);raise
    finally:write_json(output/'static-link-report.json',attempt)

def measure_stack_saved(library,decoder_record,*,roles=LINK_ORDER,receipt_path=None):
    """Attempt every declared complete export before rejecting any export bound."""
    spec=composition(roles);library=Path(library).resolve();before=identity(library)
    result=dict(schema='heptakernel.default-task-workspace-memory-stack.v1',status='FAIL',library=before,exports={},
        fixed_stack_bytes=65536,minimum_capacity_multiple=3,additional_reserve_bytes=4096,external_call_return_bytes=8,
        standalone_only=True,full_image_four_stack_proofs_required=True,
        physical_bootstrap_stack_not_proved_here=True,resident_fit_proved=False,subject_entry_calls=0,
        declared_export_count=spec['export_count'],export_analysis_attempts=0,complete_export_count=0,
        all_declared_export_analyses_attempted=False,all_declared_complete_export_graphs_analyzed=False)
    try:
        parsed=elf(library.read_bytes());section=parsed['sections']['.text']
        symbols={name:r['value'] for name,r in parsed['symbols'].items()}
        decoder=Path(shutil.which('objdump') or '').resolve();assert decoder.is_file()
        decoder_id=identity(decoder);policy=stack.load_policy()
        assert (policy['minimum_capacity_multiple'],policy['additional_reserve_bytes'])==(3,4096)
        result.update(checker=identity(Path(stack.__file__)),policy=identity(stack.POLICY),decoder=decoder_id)
        instructions=read_saved_decoder(decoder_record,section['data'],section['address'],decoder_id)
        for name in spec['exports']:
            row=dict(status='FAIL',complete_graph_analyzed=False,policy_passed=False)
            result['exports'][name]=row;result['export_analysis_attempts']+=1;analyzer=None
            try:
                analyzer=stack.Analyzer(instructions,[(section['address'],section['address']+section['size'])],symbols,-1,65536)
                bound=analyzer.function(symbols[name]);assert bound['return_sites']>0 and not analyzer.handoff_sites
                complete=bound['bytes']+8;required=3*complete+4096
                row.update(export_stack_bytes=bound['bytes'],with_one_call_return_bytes=complete,
                    required_stack_bytes=required,reachable_functions=len(analyzer.functions),
                    critical_chain=bound['chain'],complete_graph_analyzed=True,policy_passed=required<=65536,
                    status='PASS' if required<=65536 else 'FAIL')
                result['complete_export_count']+=1
            except Exception as error:
                row.update(analysis_error=repr(error),analysis_error_type=type(error).__name__)
                if analyzer is not None:
                    row['partial_function_addresses']=sorted(analyzer.functions)
                    row['partial_function_count']=len(analyzer.functions)
            finally:
                if receipt_path is not None:write_json(receipt_path,result)
        analyzed={name:row for name,row in result['exports'].items() if row['complete_graph_analyzed']}
        analysis_failures={name:row for name,row in result['exports'].items() if not row['complete_graph_analyzed']}
        policy_failures={name:row for name,row in analyzed.items() if not row['policy_passed']}
        worst=max(analyzed,key=lambda name:analyzed[name]['required_stack_bytes']) if analyzed else None
        result.update(maximum_export=worst,required_stack_bytes=analyzed[worst]['required_stack_bytes'] if worst else None,
            all_declared_export_analyses_attempted=result['export_analysis_attempts']==spec['export_count'],
            all_declared_complete_export_graphs_analyzed=len(analyzed)==spec['export_count'],
            analysis_failures=analysis_failures,policy_failures=policy_failures,
            aggregate_rejection_after_all_export_attempts=True)
        assert identity(library)==before and identity(decoder)==decoder_id
        assert result['all_declared_export_analyses_attempted']
        assert not analysis_failures and not policy_failures,dict(fixed_stack_bytes=65536,
            minimum_capacity_multiple=3,additional_reserve_bytes=4096,external_call_return_bytes=8,
            analysis_failures=analysis_failures,failing_complete_export_bounds=policy_failures)
        assert result['all_declared_complete_export_graphs_analyzed']
        result['status']='PASS';return result
    except BaseException as error:
        result['error']=repr(error);raise
    finally:
        if receipt_path is not None:write_json(receipt_path,result)

def decode_saved(raw, base, stdout):
    cursor = base
    instructions = {}
    for line in stdout.splitlines():
        match = re.match(r"^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}[ \t]+)+)(.*)$", line)
        if not match:
            continue
        address = int(match.group(1), 16)
        octets = bytes.fromhex(match.group(2))
        assert address == cursor and 0 < len(octets) <= 15
        assert raw[address - base:address - base + len(octets)] == octets
        rendered = match.group(3).split("#", 1)[0].strip().split(None, 1)
        assert rendered
        instructions[address] = stack.Instruction(address, octets, rendered[0],
                                                   rendered[1] if len(rendered) == 2 else "")
        cursor += len(octets)
    assert cursor == base + len(raw), "Decoder must cover every text byte"
    return instructions


def read_saved_decoder(record, raw, base, decoder_identity):
    assert record["process_started"] is True and record["returncode"] == 0
    assert record["output_capture_complete"] is True and record["timed_out"] is False
    assert record["requested_check"] is True and record["requested_text"] is True
    assert record["actual_check"] is False and record["actual_text"] is False
    assert record["byte_stream_capture"] is True and record["stdin_kind"] == "explicit-empty-decoder"
    assert record["timeout_seconds"] == 60
    assert record["argv"][:-1] == [decoder_identity["path"], "-D", "-z", "-w", "-b",
        "binary", "-m", "i386:x86-64", "-M", "intel", "--insn-width=16",
        "--adjust-vma=" + str(base)]
    assert record["argv"][-1] == record["original_decoder_input"]["path"]
    for name in ("stdin", "stdout", "stderr", "decoder_input"):
        assert identity(record[name]["path"]) == record[name]
    assert Path(record["stdin"]["path"]).read_bytes() == b""
    assert Path(record["decoder_input"]["path"]).read_bytes() == raw
    assert record["original_decoder_input"]["bytes"] == len(raw)
    assert record["original_decoder_input"]["sha256"] == sha(raw)
    assert not Path(record["stderr"]["path"]).read_bytes().strip()
    encoding = "utf-8" if sys.flags.utf8_mode else locale.getencoding()
    rendered = io.TextIOWrapper(io.BytesIO(Path(record["stdout"]["path"]).read_bytes()),
                                encoding=encoding, errors="strict", newline=None).read()
    return decode_saved(raw, base, rendered)

NOP_ENCODINGS = tuple(bytes.fromhex(value) for value in (
    "90", "6690", "0f1f00", "0f1f4000", "0f1f440000", "660f1f440000",
    "0f1f8000000000", "0f1f840000000000", "660f1f840000000000",
    "662e0f1f840000000000", "66662e0f1f840000000000",
    "6666662e0f1f840000000000", "666666662e0f1f840000000000",
    "66666666662e0f1f840000000000", "6666666666662e0f1f840000000000",
))

def nop_padding(raw):
    assert isinstance(raw, bytes) and len(raw) <= 15
    reached = {0}
    for offset in range(len(raw) + 1):
        if offset in reached:
            reached.update(offset + len(code) for code in NOP_ENCODINGS
                           if raw[offset:offset + len(code)] == code)
    assert len(raw) in reached, ("non-NOP linker alignment bytes", raw.hex())
    return raw.hex()

def gate_topology(answer, order):
    assert len(answer) == 256 and answer[:8] == b"HIALVO01"
    assert struct.unpack_from("<3Q", answer, 8) == (3, 5, 2)
    actual = list(struct.unpack_from("<3Q", answer, 32))
    assert actual == order and sorted(order) == [0, 1, 2]
    assert order.index(0) < order.index(2) and order.index(1) < order.index(2)
    assert answer[56:] == bytes(200)
    return dict(order=order, both_providers_precede_caller=True, extra_bytes_zero=True)

def require_link_layout(rows, library, binding):
    raw = Path(library).read_bytes()
    final = elf(raw)
    loader = ordinary_elf.validate(raw, final, list(EXPORTS))
    text = final["sections"][".text"]
    spans, alignment = [], {}
    for role, row in zip(LINK_ORDER, rows, strict=True):
        parsed = elf(Path(row["path"]).read_bytes())
        section = parsed["sections"][".text"]
        assert section["alignment"] == 16
        data = binding["objects"][role]
        spans.append([data["text_base"], data["text_base"] + data["text_bytes"], role])
        alignment[role] = section["alignment"]
        metadata = parsed["sections"][".hia.abi"]["data"]
        assert struct.unpack_from("<3Q", metadata, 8) == (1, len(ROLE_RECORDS[role]), 320)
        if role != "elapsed":
            assert data["original_text_sha256"] == data["linked_text_sha256"]
    assert [role for _, _, role in sorted(spans)] == list(LINK_ORDER)
    cursor, gaps = text["address"], []
    for start, stop, role in spans:
        expected = cursor if cursor == text["address"] else (
            (cursor + alignment[role] - 1) // alignment[role] * alignment[role])
        assert start == expected and start < stop
        fill = text["data"][cursor - text["address"]:start - text["address"]]
        assert len(fill) == start - cursor < 16
        gaps.append(dict(before_role=role, address=cursor, bytes=len(fill), hex=nop_padding(fill)))
        cursor = stop
    assert cursor == text["address"] + text["size"], "No unexplained text suffix"
    assert sum(stop - start for start, stop, _ in spans) + sum(x["bytes"] for x in gaps) == text["size"]
    return dict(loader_metadata=loader, complete_text_bytes=text["size"],
        complete_text_sha256=sha(text["data"]), original_object_text_spans=spans,
        explicit_nop_alignment=gaps, unexplained_executable_bytes=0,
        both_provider_texts_byte_identical=True)

def check_execution(result, linked_path):
    output = Path(result["output"])
    admission = output / "admission"
    observed = json.loads((output / "execution/report.json").read_bytes())
    assert observed == result["execution"] and observed["status"] == "PASS"
    assert observed["tool_bytes_unchanged"] and not observed["unknown_run_starts"]
    for name, tool in observed["tools"].items():
        assert identity(tool["path"]) == tool and mode(tool["path"]) == observed["tool_modes"][name]
    assert observed["gate_helper_attempts"] == observed["gate_helper_returns"] == observed["actual_native_gate_calls"] == 1
    assert observed["last_gate_code"] == 0 and observed["actual_decoder_processes"] == 1
    assert observed["library_loads"] == [str(admission / "gate.so"), None]
    assert len(observed["run_calls"]) == 7 and len(observed["process_events"]) == 13
    for call in observed["run_calls"]:
        assert call["process_started"] is True and call["returncode"] == 0
        assert not call["timed_out"] and call["output_capture_complete"]
        for name in ("stdin", "stdout", "stderr"):
            assert identity(call[name]["path"]) == call[name]
    core_calls = [call for call in observed["run_calls"]
                  if call["argv"] == [result["compilers"]["core"]["path"]]]
    assert len(core_calls) == 1 and core_calls[0]["requested_environment"] == {"PATH": ""}
    assert Path(core_calls[0]["stdin"]["path"]).read_bytes() == prelink24.SOURCE.read_bytes()
    assert Path(core_calls[0]["stdout"]["path"]).read_bytes() == (admission / "gate.o").read_bytes()
    compiler_events = [row for row in observed["process_events"]
                       if row["executable"] in {item["path"] for item in result["compilers"].values()}]
    assert len(compiler_events) == 7 and all(row["environment"] == {"PATH": ""} for row in compiler_events)
    assert sum(row["executable"] == result["compilers"]["disjoint"]["path"] for row in compiler_events) == 6
    decoders = [call for call in observed["run_calls"] if "decoder_input" in call]
    assert len(decoders) == 1
    raw = elf(Path(linked_path).read_bytes())["sections"][".text"]
    read_saved_decoder(decoders[0], raw["data"], raw["address"], observed["tools"]["objdump"])
    assert result["actual_hia_compiler_processes"] == 7
    assert result["actual_native_gate_calls"] == result["actual_decoder_processes"] == 1
    assert result["subject_library_loaded"] is False
    for name in ("subject_host_calls", "privileged_subject_operations", "guest_executions", "physical_page_accesses"):
        assert result[name] == 0
    return decoders[0]

def verify_gate_and_link(result, rows):
    output = Path(result["output"]) / "admission"
    graph, linked = result["graph"], result["graph"]["linked"]
    saved = json.loads((output / "static-link-report.json").read_bytes())
    assert saved["schema"] == LINK_SCHEMA and saved["status"] == "STATIC_LINKED"
    assert saved["subject_library_loaded"] is False and saved["subject_entry_calls"] == 0
    assert saved["prelink"] == graph["prelink"] and saved["linked"] == linked
    assert set(saved["tools"]) == {"ld", "nm"}
    for tool in saved["tools"].values():
        assert identity(tool["path"]) == tool
    commands = saved["commands"]
    assert [row["label"] for row in commands] == ["subject-link", "subject-undefined-symbols"]
    shared = str(output / "linked" / (ENTRY + ".so"))
    assert linked["path"] == shared
    assert commands[0]["arguments"][:9] == [saved["tools"]["ld"]["path"], "-shared",
        "--no-undefined", "-Bsymbolic", "--hash-style=gnu", "-z", "noexecstack", "-o", shared]
    assert len(commands[0]["arguments"]) == 12
    fd_paths = commands[0]["arguments"][9:]
    assert len(set(fd_paths)) == 3 and all(re.fullmatch(r"/proc/self/fd/[0-9]+", path) for path in fd_paths)
    assert commands[1]["arguments"] == [saved["tools"]["nm"]["path"], "-u", shared]
    for command_row in commands:
        assert command_row["returncode"] == 0
        for name in ("stdout", "stderr"):
            assert identity(command_row[name]["path"]) == command_row[name]
            assert Path(command_row[name]["path"]) == output / (command_row["label"] + "." + name)
    assert not Path(commands[1]["stdout"]["path"]).read_bytes().strip()
    gate = graph["prelink"]
    assert (gate["objects"], gate["records"], gate["relocations"], gate["code"]) == (3, 5, 2, 0)
    assert (gate["object_capacity"], gate["output_bytes"], gate["linux_memfd_seals"]) == (24, 256, 15)
    assert gate["admitted_object_sha256"] == [row["object_sha256"] for row in rows]
    assert gate["complete_readonly_input_unchanged"] and gate["immutable_link_inputs"]
    assert gate["selected_by_object_count"] is True
    payload = (output / "bundle.bin").read_bytes()
    assert payload == bundle([Path(row["path"]).read_bytes() for row in rows])
    answer, workspace = (output / "gate-output.bin").read_bytes(), (output / "gate-workspace.bin").read_bytes()
    topology = gate_topology(answer, gate["order"])
    assert len(workspace) == 65536
    assert (gate["input_sha256"], gate["output_sha256"], gate["workspace_sha256"]) == (
        sha(payload), sha(answer), sha(workspace))
    lock, receipt = prelink24.load_lock(), gate["native_gate"]
    assert receipt["lock_sha256"] == sha(prelink24.LOCK_PATH.read_bytes())
    assert (receipt["object_capacity"], receipt["output_bytes"], receipt["workspace_bytes"]) == (24, 256, 65536)
    assert receipt["compiler_sha256"] == result["compilers"]["core"]["sha256"] == lock["compiler_sha256"]
    assert (output / "gate.hepta").read_bytes() == prelink24.SOURCE.read_bytes()
    gate_object = (output / "gate.o").read_bytes()
    assert gate_object == (output / "gate.stdout").read_bytes() and not (output / "gate.stderr").read_bytes()
    assert sha(gate_object) == receipt["object_sha256"] == lock["object_sha256"]
    text = elf(gate_object)["sections"][".text"]["data"]
    assert text == elf((output / "gate.so").read_bytes())["sections"][".text"]["data"]
    assert sha(text) == receipt["loaded_complete_text_sha256"] == lock["text_sha256"]
    assert receipt["loaded_complete_text_unchanged"] is True
    assert receipt["source_sha256"] == lock["source_sha256"]
    assert receipt["profile"] == gate["profile"] == lock["profile"]
    assert receipt["abi_record_capacity"] == lock["abi_record_capacity"] == 1024
    assert receipt["original_16_object_gate_and_locks_unchanged"] is True and receipt["undefined_symbols"] == []
    assert linked["subject_library_loaded"] is False and linked["subject_entry_calls"] == 0
    assert linked["admitted_objects_match_linked_objects"] and linked["complete_linked_text_unchanged"]
    assert linked["undefined_symbols"] == []
    assert sha(Path(shared).read_bytes()) == linked["shared_sha256"]
    binding = text_bindings(rows, shared)
    assert linked["bindings"] == [binding["objects"][role] for role in LINK_ORDER]
    return topology

def check_complete(result):
    assert result["schema"] == SCHEMA and result["status"] == "COMPILED"
    output = Path(result["output"])
    verify_sources(result)
    assert result["qualifications"] == qualifications(result["compilers"])
    assert result["output_files"] == files(output) and result["output_modes"] == output_modes(output)
    assert list(result["objects"]) == list(LINK_ORDER) or set(result["objects"]) == set(LINK_ORDER)
    assert len(result["commands"]) == 6
    rows = [result["objects"][role] for role in LINK_ORDER]
    for role, row in zip(LINK_ORDER, rows, strict=True):
        assert row["path"] == str(output / "objects" / (role + ".o"))
        assert row["compiler_sha256"] == result["compilers"]["disjoint"]["sha256"]
        assert row["empty_PATH_identical_compiles"] == 2
        source_file = output / "objects" / (role + ".hepta")
        assert source_file.read_bytes() == role_source(role)
        for index in range(2):
            call = result["commands"][2 * LINK_ORDER.index(role) + index]
            assert call["label"] == role + ".compile-" + str(index)
            assert call["started"] is True and call["timed_out"] is False and call["returncode"] == 0
            assert call["environment"] == {"PATH": ""} and call["argv"] == [result["compilers"]["disjoint"]["path"]]
            assert call["stdin"] == identity(source_file)
            for name in ("stdout", "stderr"):
                assert identity(call[name]["path"]) == call[name]
            assert Path(call["stdout"]["path"]).read_bytes() == Path(row["path"]).read_bytes()
            assert Path(call["stderr"]["path"]).read_bytes() == b""
        inspect_object(row, role)
    linked = result["graph"]["linked"]["path"]
    assert result["library"] == identity(linked)
    binding = text_bindings(rows, linked)
    assert result["static_text_binding"] == binding
    assert result["complete_link_layout"] == require_link_layout(rows, linked, binding)
    assert result["gate_topology"] == verify_gate_and_link(result, rows)
    decoder_record = check_execution(result, linked)
    measured = measure_stack_saved(linked, decoder_record)
    stored = json.loads((output / "standalone-stack.json").read_bytes())
    # JSON persistence changes tuples to lists; compare canonical JSON, never lose u64 values.
    assert json.dumps(measured, sort_keys=True) == json.dumps(result["stack"], sort_keys=True) == json.dumps(stored, sort_keys=True)
    assert measured["status"] == "PASS" and set(measured["exports"]) == set(EXPORTS)
    assert measured["complete_export_count"] == measured["export_analysis_attempts"] == 3
    assert measured["analysis_failures"] == measured["policy_failures"] == {}
    assert measured["required_stack_bytes"] <= 65536
    assert all(row["required_stack_bytes"] == 3 * (row["export_stack_bytes"] + 8) + 4096
               for row in measured["exports"].values())
    assert result["default_runtime_adopted"] is False and result["full_linux_acceptance"] == "HOLD"
    return result


@contextmanager
def readonly_execution_boundary(record):
    active = [True]
    record.update(events=[], refused_events=[], new_compilers=0, new_decoders=0,
                  new_native_gate_calls=0, new_subject_loads=0, new_subject_calls=0)
    forbidden = {"subprocess.Popen", "ctypes.dlopen", "ctypes.call_function", "os.system",
                 "os.fork", "os.forkpty", "os.posix_spawn", "os.posix_spawnp", "os.exec",
                 "os.spawn", "os.spawnv", "os.spawnve", "os.spawnvp", "os.spawnvpe"}
    def audit(event, arguments):
        if active[0] and event in forbidden:
            item = dict(event=event, arguments=repr(arguments))
            record["events"].append(item)
            record["refused_events"].append(item)
            raise AssertionError(("Saved readback must not execute", event))
    sys.addaudithook(audit)
    try:
        yield
        assert not record["refused_events"], "Caught execution refusals remain fatal"
    finally:
        active[0] = False

def check_temporary(excluded):
    temporary = Path(os.environ["TMPDIR"])
    assert temporary.is_absolute() and temporary.resolve() == temporary and temporary.is_dir()
    for root in (ROOT, *(Path(value).resolve() for value in excluded)):
        assert not temporary.is_relative_to(root) and not root.is_relative_to(temporary)
    return str(temporary)

def build(output, *, core_compiler, disjoint_compiler_dir):
    paths = dict(core=Path(core_compiler).resolve(),
        disjoint=Path(disjoint_compiler_dir).resolve() / "compiler-rebuilt-2")
    qualifier_roots = [path.parent for path in paths.values()]
    temporary = check_temporary(qualifier_roots)
    output = fresh_output(output, excluded=qualifier_roots)
    result = dict(schema=SCHEMA, status="RUNNING", output=str(output), commands=[], objects={},
        temporary_directory=temporary, actual_hia_compiler_processes=0, actual_native_gate_calls=0,
        actual_decoder_processes=0, subject_library_loaded=False, subject_host_calls=0,
        privileged_subject_operations=0, guest_executions=0, physical_page_accesses=0,
        default_runtime_adopted=False, full_linux_acceptance="HOLD")
    observed = None
    try:
        result["binding"] = source_binding()
        result["source_inputs"], result["source_modes"] = snapshot_sources(output)
        result["compilers"] = {name: identity(path) for name, path in paths.items()}
        result["qualifications"] = qualifications(result["compilers"])
        result["python"], result["python_version"] = identity(Path(sys.executable).resolve()), sys.version
        admission = output / "admission"
        admission.mkdir()
        with execution_records(output / "execution", compilers=result["compilers"],
                               gate_directory=admission) as observed:
            rows = compile_objects(result, output, paths["disjoint"])
            result["graph"] = admit_and_link_static(paths["core"], admission, rows)
            linked = result["graph"]["linked"]["path"]
            result["library"] = identity(linked)
            result["static_text_binding"] = text_bindings(rows, linked)
            result["complete_link_layout"] = require_link_layout(rows, linked, result["static_text_binding"])
            result["gate_topology"] = verify_gate_and_link(result, rows)
            result["stack"] = measure_stack(linked, receipt_path=output / "standalone-stack.json")
        compiler_events = [event for event in observed["process_events"]
                           if event["executable"] in {str(path) for path in paths.values()}]
        assert len(compiler_events) == 7 and all(event["environment"] == {"PATH": ""} for event in compiler_events)
        result.update(execution=observed, actual_hia_compiler_processes=7,
                      actual_native_gate_calls=1, actual_decoder_processes=1, status="COMPILED")
        result["output_files"], result["output_modes"] = files(output), output_modes(output)
        boundary = {}
        with readonly_execution_boundary(boundary):
            check_complete(result)
        result["saved_bytes_check_boundary"] = boundary
    except BaseException as error:
        result.update(status="FAIL", error=repr(error), traceback=traceback.format_exc())
        raise
    finally:
        if observed is not None:
            result["execution"] = observed
        if result["status"] != "COMPILED":
            known = sum(call.get("started") is True for call in result["commands"])
            possible = sum(call.get("started") is not True and any(event["argv"] == call["argv"]
                for event in (observed or {}).get("process_events", [])) for call in result["commands"])
            core = result.get("compilers", {}).get("core", {}).get("path")
            for call in (observed or {}).get("run_calls", []):
                if call["argv"] == [core]:
                    known += call["process_started"] is True
                    possible += call["process_started"] is None
            result["actual_hia_compiler_processes"] = known if not possible else None
            result["hia_process_count_bounds"] = [known, known + possible]
            result["actual_native_gate_calls"] = (observed or {}).get("actual_native_gate_calls", 0)
            result["actual_decoder_processes"] = (observed or {}).get("actual_decoder_processes", 0)
        result["output_files"], result["output_modes"] = files(output), output_modes(output)
        write_json(output / "report.json", result)
    return result

def verify_build(report):
    data = json.loads(Path(report).read_bytes()) if not isinstance(report, dict) else report
    boundary = {}
    with readonly_execution_boundary(boundary):
        check_complete(data)
    assert not boundary["refused_events"]
    return data

def verify(report_path, *, output):
    report_path = Path(report_path).resolve()
    result = json.loads(report_path.read_bytes())
    graph = Path(result["output"]).resolve()
    qualifier_roots = [Path(row["path"]).parent for row in result["compilers"].values()]
    output = fresh_output(output, excluded=(graph, *qualifier_roots))
    report = dict(schema=SAVED_SCHEMA, status="RUNNING", original_report=identity(report_path),
        new_hia_compilers=0, new_decoders=0, new_gate_calls=0, new_subject_loads=0,
        new_subject_calls=0, new_privileged_operations=0, new_guest_executions=0)
    boundary = {}
    try:
        with readonly_execution_boundary(boundary):
            before_graph = dict(files=files(graph), modes=output_modes(graph), report=identity(report_path))
            before_source = {str(path): exact_file(path) for path in source_paths()}
            before_tools = qualifications(result["compilers"])
            check_complete(result)
            assert before_graph == dict(files=files(graph), modes=output_modes(graph), report=identity(report_path))
            assert before_source == {str(path): exact_file(path) for path in source_paths()}
            assert before_tools == qualifications(result["compilers"])
            report.update(status="PASS", graph_files=len(before_graph["files"]) + 1,
                source_files=len(before_source), qualification_files=len(before_tools["files"]),
                complete_exports=3, all_original_bytes_and_modes_unchanged=True, stack=result["stack"])
    except BaseException as error:
        report.update(status="FAIL", error=repr(error), traceback=traceback.format_exc())
        raise
    finally:
        report["execution_boundary"] = boundary
        report["output_files"], report["output_modes"] = files(output), output_modes(output)
        write_json(output / "report.json", report)
    return report

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    fresh = commands.add_parser("build")
    fresh.add_argument("--output", type=Path, required=True)
    fresh.add_argument("--core-compiler", type=Path, required=True)
    fresh.add_argument("--disjoint-compiler-dir", type=Path, required=True)
    saved = commands.add_parser("verify")
    saved.add_argument("--report", type=Path, required=True)
    saved.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.action == "build":
        result = build(args.output, core_compiler=args.core_compiler,
                       disjoint_compiler_dir=args.disjoint_compiler_dir)
    else:
        result = verify(args.report, output=args.output)
    print(json.dumps(dict(status=result["status"], output=str(args.output),
        subject_calls=0, new_decoders=result.get("actual_decoder_processes", 0)), sort_keys=True))

if __name__ == "__main__":
    main()
