#!/usr/bin/env python3
"""Compile and exercise closed ordinary HIA time components, retaining replay data."""
from __future__ import annotations

import argparse
import ast
from collections import Counter
import contextlib
import ctypes
import hashlib
import importlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import subprocess
import sys
import time

if sys.flags.optimize or not __debug__:
    raise SystemExit("Native qualification requires assertions")

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import bootstrap_hia_link_disjoint as disjoint
import build_hia_linux_vfs_dispatch as linking
import check_stack_unsigned_core_arithmetic as stack
import hia_ordinary_elf as ordinary_elf
from hia_link_scalar_support import elf
from hia_link_views_support import abi_records, bundle, parameter_ffi
from hia_object_snapshot import sealed_objects, verify_originals
import linux_time64_native_static as static_admission

LEGACY_BUILD_SCHEMA = "heptakernel.linux-time64-native-build.v1"
BUILD_SCHEMA = "heptakernel.linux-time64-native-build.v2"
HOST_SCHEMA = "heptakernel.linux-time64-native-host.v2"
GUARD = 32
ALIGNMENTS = (0, 1)
KINDS = {1: "u64", 6: "readbuf", 7: "mutbuf"}
RESULT_KINDS = {1: "u64", 5: "bool"}
COMPONENTS = {
    "values": "linux_time64_values_v1",
    "arithmetic": "linux_time64_arithmetic_v1",
    "timeval": "linux_timeval64_values_v1",
    "calendar": "linux_calendar64_values_v1",
    "predicates": "linux_time64_predicates_v1",
    "jiffies": "linux_jiffies64_v1",
    "ktime": "linux_ktime_units_v1",
    "ktime_scalars": "linux_ktime_scalars_v1",
    "ktime_order": "linux_ktime_order_v1",
    "ktime_set": "linux_ktime_set_v1",
    "ktime_add_safe": "linux_ktime_add_safe_v1",
    "ktime_delta": "linux_ktime_delta_v1",
    "clocksource_delta": "linux_clocksource_delta_v1",
    "clocksource_cyc2ns": "linux_clocksource_cyc2ns_v1",
    "clock_mult_shift": "linux_clock_mult_shift_v1",
    "clocksource_limits": "linux_clocksource_limits_v1",
    "nsecs_to_jiffies_hz": "linux_nsecs_to_jiffies_hz_v1",
    "clockevent_delta2ns": "linux_clockevent_delta2ns_v1",
    "jiffies64_to_units_hz": "linux_jiffies64_to_units_hz_v1",
    "jiffies_to_units_hz": "linux_jiffies_to_units_hz_v1",
    "units_to_jiffies_hz": "linux_units_to_jiffies_hz_v1",
    "jiffies_clock_hz": "linux_jiffies_clock_hz_v1",
    "kstrtoull": "linux_kstrtoull_v1",
    "kstrtoll": "linux_kstrtoll_v1",
    "kstrto32": "linux_kstrto32_v1",
    "hweight": "linux_hweight_v1",
    "kstrtobool": "linux_kstrtobool_v1",
    "bitmap_onto": "linux_bitmap_onto_v1",
}
CORPUS_MODULES = {
    "jiffies": ("linux_jiffies64_native_cases", "linux_jiffies64_native_cases"),
    "ktime": ("linux_ktime_units_native_cases", "linux_ktime_units_native_cases"),
    "ktime_order": ("linux_ktime_order_native_cases", "linux_ktime_order_native_cases"),
    "ktime_set": ("linux_ktime_set_native_cases", "linux_ktime_set_native_cases"),
    "ktime_delta": ("linux_ktime_delta_native_cases", "linux_ktime_delta_native_cases"),
    "clocksource_delta": ("linux_clocksource_delta_native_cases", "linux_clocksource_delta_native_cases"),
    "clocksource_cyc2ns": ("linux_clocksource_cyc2ns_native_cases", "linux_clocksource_cyc2ns_v1_reference"),
    "clock_mult_shift": ("linux_clock_mult_shift_native_cases", "linux_clock_mult_shift_v1_reference"),
    "clocksource_limits": ("linux_clocksource_limits_native_cases", "linux_clocksource_limits_native_cases"),
    "nsecs_to_jiffies_hz": ("linux_nsecs_to_jiffies_hz_native_cases", "linux_nsecs_to_jiffies_hz_native_cases"),
    "clockevent_delta2ns": ("linux_clockevent_delta2ns_native_cases", "linux_clockevent_delta2ns_native_cases"),
    "jiffies64_to_units_hz": ("linux_jiffies64_to_units_hz_native_cases", "linux_jiffies64_to_units_hz_native_cases"),
    "jiffies_to_units_hz": ("linux_jiffies_to_units_hz_native_cases", "linux_jiffies_to_units_hz_native_cases"),
    "units_to_jiffies_hz": ("linux_units_to_jiffies_hz_native_cases", "linux_units_to_jiffies_hz_native_cases"),
    "jiffies_clock_hz": ("linux_jiffies_clock_hz_native_cases", "linux_jiffies_clock_hz_native_cases"),
    "kstrtoull": ("linux_kstrtoull_native_cases", "linux_kstrtoull_native_cases"),
    "kstrtoll": ("linux_kstrtoll_native_cases", "linux_kstrtoll_native_cases"),
    "kstrto32": ("linux_kstrto32_native_cases", "linux_kstrto32_native_cases"),
    "hweight": ("linux_hweight_native_cases", "linux_hweight_native_cases"),
    "kstrtobool": ("linux_kstrtobool_native_cases", "linux_kstrtobool_native_cases"),
    "bitmap_onto": ("linux_bitmap_onto_native_cases_v1", "linux_bitmap_onto_native_cases_v1"),
}


KTIME_AUTHOR_DATA_PINS = (
    {
        "path": "src/linux_calendar64_values_v1.hepta",
        "bytes": 9133,
        "sha256": "c3608b5030f3a35a0fb9827b4bb336084826373aa51ab9141a0919a07f134d81",
        "git_blob": "a898ee81e1a565f33975da21918dce4190035048",
        "mode": 420
    },
    {
        "path": "tests/fixtures/linux_ktime_units_v1/generate_hia_selfhost.py.txt",
        "bytes": 86483,
        "sha256": "3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0",
        "git_blob": "5a509c2592420c6fcb869be2dc41da2e1630a419",
        "mode": 420
    },
    {
        "path": "tests/fixtures/linux_ktime_units_v1/hia_selfhost_signed.py.txt",
        "bytes": 3642,
        "sha256": "eb3140aed200e975f613b68b9e4d386dd3a8343596439dfa747646e93c40b555",
        "git_blob": "d831a704c6e21eb9d2bcf145d18a229c53916b5d",
        "mode": 420
    },
)


KTIME_SCALARS_AUTHOR_DATA_PINS = (
    {
        "path": "src/linux_jiffies64_v1.hepta",
        "bytes": 1644,
        "sha256": "3977553fb28e95becfd175c667dff1737b6d04dcb4116142265f2b2f81e11617",
        "git_blob": "45f81a6886c901ea9670fdbd97473873f5a56794",
        "mode": 420
    },
    {
        "path": "tests/fixtures/linux_ktime_units_v1/generate_hia_selfhost.py.txt",
        "bytes": 86483,
        "sha256": "3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0",
        "git_blob": "5a509c2592420c6fcb869be2dc41da2e1630a419",
        "mode": 420
    },
    {
        "path": "tests/fixtures/linux_ktime_units_v1/hia_selfhost_signed.py.txt",
        "bytes": 3642,
        "sha256": "eb3140aed200e975f613b68b9e4d386dd3a8343596439dfa747646e93c40b555",
        "git_blob": "d831a704c6e21eb9d2bcf145d18a229c53916b5d",
        "mode": 420
    },
)


KTIME_ORDER_AUTHOR_DATA_PINS = (
    {
        "path": "compatibility/hia-link-disjoint-toolchain-lock.json",
        "bytes": 4436,
        "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04",
        "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f",
        "mode": 420
    },
    {
        "path": "compatibility/native-linux-jiffies64-v1-abi.json",
        "bytes": 8537,
        "sha256": "9ac3d9eb75358a5a9ef97c400f912e1d57f0953d23a1ee7611fdb927f08efe0c",
        "git_blob": "e74305e0da57fde8f6985e6f80996251d2d85c68",
        "mode": 420
    },
    {
        "path": "src/linux_time64_values_v1.hepta",
        "bytes": 19589,
        "sha256": "5c774fd235bb253655835e7237235f3e8dc3f885b59708d52edfcb4fd84982f1",
        "git_blob": "e47232fcc904c97aa5c8feffaf68f7e855a2cfc0",
        "mode": 420
    },
)


KTIME_SET_ADD_SAFE_AUTHOR_DATA_PINS = (
    {
        "path": "compatibility/hia-link-disjoint-toolchain-lock.json",
        "bytes": 4436,
        "git_blob": "a4b8a2a59ba99c11187cd93c8b0ca402088cd28f",
        "sha256": "c05b0f5e5b788eef41862db23e42f9111c34405211201d9b9099beb48768cf04",
        "mode": 420
    },
    {
        "path": "src/linux_ktime_order_v1.hepta",
        "bytes": 1589,
        "git_blob": "75c9d406932ce08f9b860eca087eb98d181d1707",
        "sha256": "dd79981d3932688d9b459a699bbdd5470b4e36e4c980f0a947d972c5a113e5ce",
        "mode": 420
    },
    {
        "path": "tests/fixtures/linux_ktime_units_v1/generate_hia_selfhost.py.txt",
        "bytes": 86483,
        "git_blob": "5a509c2592420c6fcb869be2dc41da2e1630a419",
        "sha256": "3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0",
        "mode": 420
    },
    {
        "path": "tests/fixtures/linux_ktime_units_v1/hia_selfhost_signed.py.txt",
        "bytes": 3642,
        "git_blob": "d831a704c6e21eb9d2bcf145d18a229c53916b5d",
        "sha256": "eb3140aed200e975f613b68b9e4d386dd3a8343596439dfa747646e93c40b555",
        "mode": 420
    },
)


KTIME_DELTA_AUTHOR_DATA_PINS = (
    {
        "path": "tests/fixtures/linux_ktime_delta_v1/generate_hia_selfhost.py.txt",
        "bytes": 86483,
        "sha256": "3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0",
        "git_blob": "5a509c2592420c6fcb869be2dc41da2e1630a419",
        "mode": 420
    },
    {
        "path": "tests/fixtures/linux_ktime_delta_v1/hia_selfhost_signed.py.txt",
        "bytes": 3642,
        "sha256": "eb3140aed200e975f613b68b9e4d386dd3a8343596439dfa747646e93c40b555",
        "git_blob": "d831a704c6e21eb9d2bcf145d18a229c53916b5d",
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
        "path": "src/linux_ktime_units_v1.hepta",
        "bytes": 5278,
        "sha256": "79a65870741481189201a10d1cf5eac1d43d267ff88f1868353e16831648f36d",
        "git_blob": "6596b3f8b21e83a563569c7aa0aee4a995cccbdd",
        "mode": 420
    },
    {
        "path": "compatibility/native-linux-ktime-units-v1-abi.json",
        "bytes": 5845,
        "sha256": "98865ba52eb5dabfde8b2ec0251a0907b95cab3760ffffec03caeb8262e3c312",
        "git_blob": "cb580b9b44493a3af2bf58a7c5441c7169070ab3",
        "mode": 420
    },
    {
        "path": "tests/fixtures/linux_ktime_delta_v1/units_interpreter.py.txt",
        "bytes": 12525,
        "sha256": "ebeb0a0ce499d858d5c704e6bd4bd98a19ecb8d39e8d852a02ff292284a6b1e8",
        "git_blob": "2ad646632fb785ad0b105103596a2380d41f731d",
        "mode": 420
    },
)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return {"path": str(path), "bytes": len(raw), "sha256": sha(raw),
            "mode": stat.S_IMODE(path.stat().st_mode)}


def save_json(path, value):
    Path(path).write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def fresh_output(path):
    path = Path(path)
    assert path.is_absolute() and path.resolve() == path
    assert not path.is_relative_to(ROOT), "Evidence must be outside the checkout"
    path.mkdir(parents=True, exist_ok=False, mode=0o700)
    return path


def component(name):
    assert name in COMPONENTS
    stem = COMPONENTS[name]
    source = ROOT / "src" / (stem + ".hepta")
    abi = ROOT / "compatibility" / ("native-" + stem.replace("_", "-") + "-abi.json")
    contract = json.loads(abi.read_bytes())
    raw = source.read_bytes()
    assert contract["source"] == source.relative_to(ROOT).as_posix()
    assert contract["source_identity"]["sha256"] == sha(raw)
    assert contract["profile"] == "hepta.hia.program.disjoint.v1"
    assert contract["imports"] == [] and not re.search(rb"^imports?\b", raw, re.M)
    exports = contract["exports"]
    names = [row["name"] for row in exports]
    assert len(names) == len(set(names)) and names
    assert raw.splitlines()[:2] == [
        b"hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf",
        ("exports(" + ",".join(names) + ")").encode()]
    for row in exports:
        kinds = [KINDS[code] for code in row["parameter_codes"]]
        assert type(row["result_code"]) is int
        result_kind = RESULT_KINDS[row["result_code"]]
        assert row["result"] == result_kind
        assert type(row["metadata_contract"]) is int and row["metadata_contract"] == 1
        if result_kind == "bool":
            canonical = row["canonical_result_values"]
            assert type(canonical) is list and canonical == [0, 1]
            assert all(type(value) is int for value in canonical)
        assert row["scalar_register_words"] == sum(2 if kind.endswith("buf") else 1 for kind in kinds)
        assert row["scalar_register_words"] <= 6
        signature = re.search(rb"^fn " + row["name"].encode() + rb"\(([^()]*)\) -> \((u64|bool)\)", raw, re.M)
        assert signature
        assert signature.group(2).decode() == result_kind
        assert [item.split(":")[1] for item in signature.group(1).decode().split(",")] == kinds
    cases_module, reference_module = CORPUS_MODULES.get(name, (stem + "_cases", stem + "_reference"))
    cases = importlib.import_module(cases_module)
    reference = importlib.import_module(reference_module)
    assert tuple(reference.EXPORTS) == tuple(names)
    return {"name": name, "stem": stem, "source": source, "abi": abi,
            "contract": contract, "exports": exports, "cases": cases,
            "reference": reference}


def locked_linux_paths(subject):
    lock_path = subject["abi"].with_name(subject["abi"].name.replace("-abi.json", "-linux-source-lock.json"))
    lock = json.loads(lock_path.read_bytes())
    assert lock["commit"] == subject["contract"]["linux_reference"]["commit"]
    assert lock_path.relative_to(ROOT).as_posix() == subject["contract"]["linux_reference"]["lock"]
    files = lock["files"]
    assert type(files) in (dict, list) and files
    entries = list(files.items()) if type(files) is dict else [(row["local_path"], row) for row in files]
    assert len({name for name, _ in entries}) == len(entries)
    paths = {lock_path}
    for name, row in entries:
        relative = Path(name)
        assert not relative.is_absolute() and ".." not in relative.parts
        path = ROOT / relative
        assert path.resolve() == path and path.is_file() and not path.is_symlink()
        raw = path.read_bytes()
        assert type(row["bytes"]) is int and len(raw) == row["bytes"]
        assert sha(raw) == row["sha256"]
        paths.add(path)
    return paths


def ktime_author_data_paths(subject):
    """Read the three pinned author data files without importing their content."""
    if subject["name"] != "ktime":
        return set()
    paths = set()
    for pin in KTIME_AUTHOR_DATA_PINS:
        relative = Path(pin["path"])
        assert not relative.is_absolute() and ".." not in relative.parts
        path = ROOT / relative
        assert path.resolve() == path and path.is_file() and not path.is_symlink()
        raw = path.read_bytes()
        assert len(raw) == pin["bytes"] and sha(raw) == pin["sha256"]
        assert static_admission.git_blob(raw) == pin["git_blob"]
        assert stat.S_IMODE(path.stat().st_mode) == pin["mode"]
        paths.add(path)
    assert len(paths) == len(KTIME_AUTHOR_DATA_PINS) == 3
    return paths


def ktime_scalars_author_data_paths(subject):
    """Read the separate scalar leaf's three pinned author data files without importing their content."""
    if subject["name"] != "ktime_scalars":
        return set()
    paths = set()
    for pin in KTIME_SCALARS_AUTHOR_DATA_PINS:
        relative = Path(pin["path"])
        assert not relative.is_absolute() and ".." not in relative.parts
        path = ROOT / relative
        assert path.resolve() == path and path.is_file() and not path.is_symlink()
        raw = path.read_bytes()
        assert len(raw) == pin["bytes"] and sha(raw) == pin["sha256"]
        assert static_admission.git_blob(raw) == pin["git_blob"]
        assert stat.S_IMODE(path.stat().st_mode) == pin["mode"]
        paths.add(path)
    assert len(paths) == len(KTIME_SCALARS_AUTHOR_DATA_PINS) == 3
    return paths


def ktime_order_author_data_paths(subject):
    """Read the order leaf's three pinned author data files without executing them."""
    if subject["name"] != "ktime_order":
        return set()
    paths = set()
    for pin in KTIME_ORDER_AUTHOR_DATA_PINS:
        relative = Path(pin["path"])
        assert not relative.is_absolute() and ".." not in relative.parts
        path = ROOT / relative
        assert path.resolve() == path and path.is_file() and not path.is_symlink()
        raw = path.read_bytes()
        assert len(raw) == pin["bytes"] and sha(raw) == pin["sha256"]
        assert static_admission.git_blob(raw) == pin["git_blob"]
        assert stat.S_IMODE(path.stat().st_mode) == pin["mode"]
        paths.add(path)
    assert len(paths) == len(KTIME_ORDER_AUTHOR_DATA_PINS) == 3
    return paths


def ktime_set_add_safe_author_data_paths(subject):
    """Bind the four complete author data files shared by these two scalar leaves."""
    if subject["name"] not in ("ktime_set", "ktime_add_safe"):
        return set()
    paths = set()
    for pin in KTIME_SET_ADD_SAFE_AUTHOR_DATA_PINS:
        relative = Path(pin["path"])
        assert not relative.is_absolute() and ".." not in relative.parts
        path = ROOT / relative
        assert path.resolve() == path and path.is_file() and not path.is_symlink()
        raw = path.read_bytes()
        assert len(raw) == pin["bytes"] and sha(raw) == pin["sha256"]
        assert static_admission.git_blob(raw) == pin["git_blob"]
        assert stat.S_IMODE(path.stat().st_mode) == pin["mode"]
        paths.add(path)
    assert len(paths) == len(KTIME_SET_ADD_SAFE_AUTHOR_DATA_PINS) == 4
    return paths


def ktime_delta_author_data_paths(subject):
    """Read the delta leaf's six pinned author data files without executing them."""
    if subject["name"] != "ktime_delta":
        return set()
    paths = set()
    for pin in KTIME_DELTA_AUTHOR_DATA_PINS:
        relative = Path(pin["path"])
        assert not relative.is_absolute() and ".." not in relative.parts
        path = ROOT / relative
        assert path.resolve() == path and path.is_file() and not path.is_symlink()
        raw = path.read_bytes()
        assert len(raw) == pin["bytes"] and sha(raw) == pin["sha256"]
        assert static_admission.git_blob(raw) == pin["git_blob"]
        assert stat.S_IMODE(path.stat().st_mode) == pin["mode"]
        paths.add(path)
    assert len(paths) == len(KTIME_DELTA_AUTHOR_DATA_PINS) == 6
    return paths



def clocksource_delta_author_data_paths(subject):
    """Bind the four shared source-data pins used by this supplied-u64 leaf."""
    if subject["name"] != "clocksource_delta":
        return set()
    paths = set()
    for pin in KTIME_SET_ADD_SAFE_AUTHOR_DATA_PINS:
        relative = Path(pin["path"])
        assert not relative.is_absolute() and ".." not in relative.parts
        path = ROOT / relative
        assert path.resolve() == path and path.is_file() and not path.is_symlink()
        raw = path.read_bytes()
        assert len(raw) == pin["bytes"] and sha(raw) == pin["sha256"]
        assert static_admission.git_blob(raw) == pin["git_blob"]
        assert stat.S_IMODE(path.stat().st_mode) == pin["mode"]
        paths.add(path)
    assert len(paths) == len(KTIME_SET_ADD_SAFE_AUTHOR_DATA_PINS) == 4
    return paths


def source_paths(subject):
    paths = {Path(__file__).resolve(), subject["source"], subject["abi"],
             Path(subject["cases"].__file__), Path(subject["reference"].__file__)}
    paths.update(disjoint.input_paths())
    paths.update(linking.prelink_input_paths())
    paths.update(stack.source_paths())
    paths.update(ROOT.glob("tests/linux_reference/time64_locked/**/*.h"))
    paths.update(ROOT.glob("tests/linux_reference/time64_locked/**/*.c"))
    paths.update(locked_linux_paths(subject))
    paths.update(ktime_author_data_paths(subject))
    paths.update(ktime_scalars_author_data_paths(subject))
    paths.update(ktime_order_author_data_paths(subject))
    paths.update(ktime_set_add_safe_author_data_paths(subject))
    paths.update(ktime_delta_author_data_paths(subject))
    paths.update(clocksource_delta_author_data_paths(subject))
    if subject["name"] == "clocksource_cyc2ns":
        paths.update(subject["cases"].author_data_paths(ROOT, component=subject["name"]))
    if subject["name"] == "clock_mult_shift":
        paths.update(subject["cases"].author_data_paths(ROOT, component=subject["name"]))
    if subject["name"] == "clocksource_limits":
        paths.update(subject["cases"].author_data_paths(ROOT, component=subject["name"]))
    if subject["name"] == "nsecs_to_jiffies_hz":
        paths.update(subject["cases"].author_data_paths(ROOT, component=subject["name"]))
    if subject["name"] == "clockevent_delta2ns":
        paths.update(subject["cases"].author_data_paths(ROOT, component=subject["name"]))
    if subject["name"] == "jiffies64_to_units_hz":
        paths.update(subject["cases"].author_data_paths(ROOT, component=subject["name"]))
    if subject["name"] == "jiffies_to_units_hz":
        paths.update(subject["cases"].author_data_paths(ROOT, component=subject["name"]))
    if subject["name"] == "units_to_jiffies_hz":
        paths.update(subject["cases"].author_data_paths(ROOT, component=subject["name"]))
    if subject["name"] == "jiffies_clock_hz":
        paths.update(subject["cases"].author_data_paths(ROOT, component=subject["name"]))
    if subject["name"] == "kstrtoull":
        paths.update(subject["cases"].author_data_paths(ROOT, component=subject["name"]))
    if subject["name"] == "kstrtoll":
        paths.update(subject["cases"].author_data_paths(ROOT, component=subject["name"]))
    if subject["name"] == "kstrto32":
        paths.update(subject["cases"].author_data_paths(ROOT, component=subject["name"]))
    if subject["name"] == "hweight":
        paths.update(subject["cases"].author_data_paths(ROOT, component=subject["name"]))
    if subject["name"] == "kstrtobool":
        paths.update(subject["cases"].author_data_paths(ROOT, component=subject["name"]))
    if subject["name"] == "bitmap_onto":
        paths.update(subject["cases"].author_data_paths(ROOT, component=subject["name"]))
    paths.add(ROOT / "src/linux_dirent64_batch.hepta")
    paths.add(ROOT / "tools" / ("author_linux_bitmap_onto_native_v1.py" if subject["name"] == "bitmap_onto" else "author_" + subject["stem"] + ".py"))
    pending = list(paths)
    visited = set()
    while pending:
        path = pending.pop().resolve()
        if path in visited:
            continue
        visited.add(path)
        assert path.is_relative_to(ROOT) and path.is_file() and not path.is_symlink()
        if path.suffix != ".py":
            continue
        tree = ast.parse(path.read_bytes(), filename=str(path))
        for node in ast.walk(tree):
            names = [alias.name for alias in node.names] if isinstance(node, ast.Import) else []
            if isinstance(node, ast.ImportFrom) and node.module:
                names.append(node.module)
            for name in names:
                relative = Path(*name.split(".")).with_suffix(".py")
                for directory in (ROOT / "tests", ROOT / "tools", ROOT):
                    candidate = directory / relative
                    if candidate.is_file():
                        pending.append(candidate)
    # The pinned static parent is source data, not an imported Python module.
    return sorted(visited | set(static_admission.provenance_paths()))


def snapshot_sources(output, subject):
    rows = {}
    for path in source_paths(subject):
        name = path.relative_to(ROOT).as_posix()
        rows[name] = identity(path)
        destination = output / "inputs" / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(path.read_bytes())
        destination.chmod(rows[name]["mode"])
    verify_sources(output, subject, rows)
    return rows


def verify_sources(output, subject, rows):
    assert set(rows) == {path.relative_to(ROOT).as_posix() for path in source_paths(subject)}
    for name, row in rows.items():
        path = ROOT / name
        saved = Path(output) / "inputs" / name
        assert identity(path) == row
        assert saved.read_bytes() == path.read_bytes()
        assert stat.S_IMODE(saved.stat().st_mode) == row["mode"]


def run_command(output, label, argv, *, input_bytes=None, environment=None):
    before = time.monotonic()
    if input_bytes is not None:
        (output / (label + ".stdin")).write_bytes(input_bytes)
    result = subprocess.run(argv, input=input_bytes, capture_output=True, timeout=120,
                            env=environment)
    (output / (label + ".stdout")).write_bytes(result.stdout)
    (output / (label + ".stderr")).write_bytes(result.stderr)
    save_json(output / (label + ".json"), {
        "argv": [str(value) for value in argv], "returncode": result.returncode,
        "elapsed_seconds": time.monotonic() - before,
        "empty_PATH": environment == {"PATH": ""}})
    assert result.returncode == 0 and not result.stderr, (label, result.returncode, result.stderr)
    return result.stdout


def expected_records(subject):
    return [[row["name"], 2, row["parameter_codes"], row["result_code"],
             row["effect_mask"], row["scalar_register_words"], 0, row["metadata_contract"]]
            for row in subject["exports"]]


def inspect_object(path, subject):
    raw = Path(path).read_bytes()
    assert struct.unpack_from("<HHI", raw, 16) == (1, 62, 1)
    parsed = elf(raw)
    section = parsed["sections"][".text"]
    exports = {name: row for name, row in parsed["symbols"].items()
               if row["info"] == 18 and row["section"] == section["index"]}
    assert set(exports) == {row["name"] for row in subject["exports"]}
    assert not [row for name, row in parsed["symbols"].items() if name and row["section"] == 0]
    assert not [row for row in parsed["sections"].values() if row["type"] in (4, 9) and row["size"]]
    records = abi_records(path)
    assert [[row[key] for key in ("name", "kind", "parameters", "result", "effects",
                                  "register_words", "calls", "contract")]
            for row in records] == expected_records(subject)
    metadata = parsed["sections"][".hia.abi"]
    assert (metadata["type"], metadata["flags"], metadata["alignment"], metadata["size"]) == (
        1, 0, 8, 32 + 320 * len(records))
    assert metadata["data"][:8] == b"HIALVW01"
    assert struct.unpack_from("<3Q", metadata["data"], 8) == (1, len(records), 320)
    spans = sorted((row["value"], row["value"] + row["size"]) for row in exports.values())
    assert all(0 <= start < end <= section["size"] for start, end in spans)
    assert all(left[1] <= right[0] for left, right in zip(spans, spans[1:]))
    return parsed, exports


def text_binding(object_path, library_path, subject):
    original, exports = inspect_object(object_path, subject)
    linked = elf(Path(library_path).read_bytes())
    ordinary_elf.validate(Path(library_path).read_bytes(), linked, list(exports))
    assert struct.unpack_from("<HHI", Path(library_path).read_bytes(), 16) == (3, 62, 1)
    section = linked["sections"][".text"]
    bases = {linked["symbols"][name]["value"] - row["value"] for name, row in exports.items()}
    assert len(bases) == 1
    base = bases.pop()
    offset = base - section["address"]
    text = original["sections"][".text"]["data"]
    assert offset >= 0 and section["data"][offset:offset + len(text)] == text
    for name, row in exports.items():
        assert linked["symbols"][name]["info"] == row["info"]
        assert linked["symbols"][name]["size"] == row["size"]
    assert linked["sections"][".hia.abi"]["data"] == original["sections"][".hia.abi"]["data"]
    assert not [row for row in linked["sections"].values() if row["type"] in (4, 9) and row["size"]]
    return {"text_bytes": len(text), "text_sha256": sha(text), "complete_text_unchanged": True,
            "export_offsets": {name: linked["symbols"][name]["value"] for name in exports}}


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
        operation = rendered[0]
        operands = rendered[1] if len(rendered) == 2 else ""
        if operation == "rep" and operands == "stos BYTE PTR [rdi],al":
            # Current objdump omits the implicit ES segment for this exact
            # REP STOSB encoding. Retain the existing stack model verbatim.
            assert octets == b"\xf3\xaa", "unsupported implicit-segment spelling"
            operands = "stos BYTE PTR es:[rdi],al"
        instructions[address] = stack.Instruction(address, octets, operation, operands)
        cursor += len(octets)
    assert cursor == base + len(raw), "Decoder must cover every text byte"
    return instructions


def measure_stack(library_path, subject, decoder_stdout):
    parsed = elf(Path(library_path).read_bytes())
    section = parsed["sections"][".text"]
    symbols = {name: row["value"] for name, row in parsed["symbols"].items()}
    instructions = decode_saved(section["data"], section["address"], decoder_stdout)
    policy = stack.load_policy()
    assert (policy["minimum_capacity_multiple"], policy["additional_reserve_bytes"]) == (3, 4096)
    measured = {}
    for row in subject["exports"]:
        name = row["name"]
        analyzer = stack.Analyzer(instructions, [(section["address"], section["address"] + section["size"])],
                                  symbols, -1, 65536)
        bound = analyzer.function(symbols[name])
        assert bound["return_sites"] > 0 and not analyzer.handoff_sites
        required = 3 * (bound["bytes"] + 8) + 4096
        assert required <= 65536
        measured[name] = {"body_bytes": bound["bytes"], "required_stack_bytes": required,
                          "reachable_functions": len(analyzer.functions), "critical_chain": bound["chain"]}
    return {"exports": measured, "fixed_stack_bytes": 65536, "standalone_only": True,
            "maximum_required_stack_bytes": max(row["required_stack_bytes"] for row in measured.values())}


def artifacts(output):
    return {path.relative_to(output).as_posix(): identity(path) for path in sorted(output.rglob("*"))
            if path.is_file() and path != output / "report.json" and not path.is_relative_to(output / "inputs")}


def verify_compiler_commands(output, compiler):
    for index in range(2):
        command = json.loads((Path(output) / "objects" / ("compile-" + str(index) + ".json")).read_bytes())
        assert command["argv"] == [str(Path(compiler).resolve())]
        assert command["empty_PATH"] is True
        assert type(command["returncode"]) is int and command["returncode"] == 0


def verify_compilers(report):
    assert set(report["compilers"]) == {"core", "disjoint"}
    qualification = report["compiler_qualification"]
    directory = Path(qualification["directory"])
    assert directory.is_absolute() and directory.resolve() == directory
    assert qualification == disjoint.validate_compiler(directory)
    compiler = directory / "compiler-rebuilt-2"
    assert report["compilers"]["disjoint"] == identity(compiler)
    assert report["compilers"]["disjoint"]["sha256"] == qualification["compiler_sha256"]
    core = report["compilers"]["core"]
    assert identity(core["path"]) == core
    assert core["sha256"] == json.loads((ROOT / "compatibility/hia-toolchain-lock.json").read_bytes())["compiler_sha256"]
    verify_compiler_commands(Path(report["output"]), compiler)


def verify_admission(report, subject):
    output = Path(report["output"]) / "admission"
    graph = report["graph"]
    lock_path = linking.UNIFIED_GATE_LOCK
    lock = json.loads(lock_path.read_bytes())
    assert lock["schema"] == "heptakernel.hia-view-prelink24-lock.v1"
    for relative, digest in lock["preserved_inputs"].items():
        assert sha((ROOT / relative).read_bytes()) == digest
    source = (output / "gate.hepta").read_bytes()
    gate_object = (output / "gate.o").read_bytes()
    assert source == (ROOT / lock["source"]).read_bytes() and sha(source) == lock["source_sha256"]
    assert gate_object == (output / "gate.stdout").read_bytes()
    assert sha(gate_object) == lock["object_sha256"] and (output / "gate.stderr").read_bytes() == b""
    gate_text = elf(gate_object)["sections"][".text"]["data"]
    assert elf((output / "gate.so").read_bytes())["sections"][".text"]["data"] == gate_text
    assert sha(gate_text) == lock["text_sha256"]
    expected_gate = {
        "abi_record_capacity": lock["abi_record_capacity"], "compiler_sha256": lock["compiler_sha256"],
        "loaded_complete_text_sha256": lock["text_sha256"], "loaded_complete_text_unchanged": True,
        "lock_sha256": sha(lock_path.read_bytes()), "object_capacity": lock["object_capacity"],
        "object_sha256": lock["object_sha256"], "original_16_object_gate_and_locks_unchanged": True,
        "output_bytes": lock["output_bytes"], "profile": lock["profile"], "source_sha256": lock["source_sha256"],
        "undefined_symbols": [], "workspace_bytes": lock["workspace_bytes"]}
    raw = Path(report["object"]["path"]).read_bytes()
    bundle_raw = (output / "bundle.bin").read_bytes()
    answer = (output / "gate-output.bin").read_bytes()
    workspace = (output / "gate-workspace.bin").read_bytes()
    assert bundle_raw == bundle([raw])
    assert len(answer) == lock["output_bytes"] == 256 and answer[:8] == b"HIALVO01"
    assert struct.unpack_from("<4Q", answer, 8) == (1, len(subject["exports"]), 0, 0)
    assert answer[40:] == bytes(216) and len(workspace) == lock["workspace_bytes"]
    assert graph["prelink"] == {
        "admitted_object_sha256": [sha(raw)], "code": 0, "complete_readonly_input_unchanged": True,
        "immutable_link_inputs": True, "input_sha256": sha(bundle_raw), "linux_memfd_seals": 15,
        "native_gate": expected_gate, "object_capacity": lock["object_capacity"], "objects": 1,
        "order": [0], "output_bytes": lock["output_bytes"], "output_sha256": sha(answer),
        "profile": lock["profile"], "records": len(subject["exports"]), "relocations": 0,
        "selected_by_object_count": True, "workspace_sha256": sha(workspace)}
    text_hash = sha(elf(raw)["sections"][".text"]["data"])
    linked = graph["linked"]
    assert linked["path"] == report["library"]["path"]
    assert linked["shared_sha256"] == report["library"]["sha256"]
    assert linked["admitted_objects_match_linked_objects"] is True
    if report["schema"] == LEGACY_BUILD_SCHEMA:
        # Retained v1 admission fixtures remain readable as historical data.
        # verify_build() accepts only v2 before any future host subject load.
        assert linked["complete_loaded_text_unchanged"] is True and linked["ctypes_result_bits"] == 64
        assert linked["native_observations"] == linked["undefined_symbols"] == []
        assert linked["bindings"] == [{"linked_text_sha256": text_hash, "object_sha256": sha(raw),
            "only_declared_rel32_changed": True, "original_text_sha256": text_hash, "relocations": []}]
    else:
        assert report["schema"] == BUILD_SCHEMA
        parsed_object, _ = inspect_object(report["object"]["path"], subject)
        assert report["static_object"] == {
            "path": report["object"]["path"], "object_sha256": sha(raw),
            "text_bytes": parsed_object["sections"][".text"]["size"],
            "text_sha256": sha(parsed_object["sections"][".text"]["data"]),
            "abi": abi_records(Path(report["object"]["path"])),
            "source_sha256": sha(subject["source"].read_bytes())}
        static_admission.verify_static_link(
            output, [report["static_object"]], subject["contract"],
            subject["source"], graph, report["static_load_observation"],
            core_identity=report["compilers"]["core"])
        assert report["subject_library_loads"] == report["subject_library_load_attempts"] == 0


def build(output, name, core_compiler, compiler_directory):
    output = fresh_output(output)
    subject = component(name)
    report = {"schema": BUILD_SCHEMA, "status": "FAIL", "component": name, "output": str(output),
              "subject_calls": 0, "guest_executions": 0, "full_linux_acceptance": "HOLD"}
    try:
        report["static_source_binding"] = static_admission.source_binding()
        report["source_inputs"] = snapshot_sources(output, subject)
        core_compiler = Path(core_compiler).resolve()
        compiler_directory = Path(compiler_directory).resolve()
        report["compiler_qualification"] = disjoint.validate_compiler(compiler_directory)
        compiler = compiler_directory / "compiler-rebuilt-2"
        lock = json.loads((ROOT / "compatibility/hia-toolchain-lock.json").read_bytes())
        assert sha(core_compiler.read_bytes()) == lock["compiler_sha256"]
        report["compilers"] = {"core": identity(core_compiler), "disjoint": identity(compiler)}
        objects = output / "objects"
        objects.mkdir()
        raw = subject["source"].read_bytes()
        compiled = [run_command(objects, "compile-" + str(index), [str(compiler)],
                                input_bytes=raw, environment={"PATH": ""}) for index in range(2)]
        assert compiled[0] == compiled[1]
        object_path = objects / "subject.o"
        object_path.write_bytes(compiled[0])
        parsed_object, _ = inspect_object(object_path, subject)
        report["object"] = identity(object_path)
        report["static_object"] = {
            "path": str(object_path), "object_sha256": sha(compiled[0]),
            "text_bytes": parsed_object["sections"][".text"]["size"],
            "text_sha256": sha(parsed_object["sections"][".text"]["data"]),
            "abi": abi_records(object_path), "source_sha256": sha(raw)}
        admission = output / "admission"
        admission.mkdir()
        boundary = static_admission.StaticLoadBoundary(admission)
        report["static_load_observation"] = boundary.state
        with boundary:
            graph = static_admission.admit_and_link_static(
                core_compiler, admission, [report["static_object"]],
                contract=subject["contract"], source=subject["source"])
        report["graph"] = graph
        library_path = Path(graph["linked"]["path"])
        report["library"] = identity(library_path)
        report["text_binding"] = text_binding(object_path, library_path, subject)
        decoder = Path(shutil.which("objdump") or "").resolve()
        assert decoder.is_file()
        report["decoder"] = identity(decoder)
        decoded = output / "decoder"
        decoded.mkdir()
        section = elf(library_path.read_bytes())["sections"][".text"]
        (decoded / "text.bin").write_bytes(section["data"])
        stdout = run_command(decoded, "objdump", [str(decoder), "-D", "-z", "-w", "-b", "binary",
            "-m", "i386:x86-64", "-M", "intel", "--insn-width=16",
            "--adjust-vma=" + str(section["address"]), str(decoded / "text.bin")])
        report["stack"] = measure_stack(library_path, subject, stdout.decode())
        verify_sources(output, subject, report["source_inputs"])
        report.update(status="COMPILED", completed_subject_compiles=2, native_admission_gate_calls=1,
                      export_count=len(subject["exports"]), artifact_files=artifacts(output),
                      subject_library_loads=0,
                      subject_library_load_attempts=report["static_load_observation"]["subject_load_attempts"])
        verify_build(report)
    except BaseException as error:
        report.update(status="FAIL", error=repr(error))
        raise
    finally:
        save_json(output / "report.json", report)
    return report


def verify_build(report):
    assert report["schema"] == BUILD_SCHEMA and report["status"] == "COMPILED"
    subject = component(report["component"])
    assert report["static_source_binding"] == static_admission.source_binding()
    output = Path(report["output"])
    verify_sources(output, subject, report["source_inputs"])
    assert artifacts(output) == report["artifact_files"]
    for row in (*report["compilers"].values(), report["object"], report["library"], report["decoder"]):
        assert identity(row["path"]) == row
    verify_compilers(report)
    raw = Path(report["object"]["path"]).read_bytes()
    for index in range(2):
        prefix = output / "objects" / ("compile-" + str(index))
        assert prefix.with_suffix(".stdout").read_bytes() == raw
        assert prefix.with_suffix(".stdin").read_bytes() == subject["source"].read_bytes()
        assert prefix.with_suffix(".stderr").read_bytes() == b""
        assert json.loads(prefix.with_suffix(".json").read_bytes())["returncode"] == 0
    verify_admission(report, subject)
    assert report["text_binding"] == text_binding(report["object"]["path"], report["library"]["path"], subject)
    assert report["stack"] == measure_stack(report["library"]["path"], subject,
                                              (output / "decoder/objdump.stdout").read_text())
    assert report["completed_subject_compiles"] == 2 and report["native_admission_gate_calls"] == 1
    assert report["subject_calls"] == report["guest_executions"] == 0
    assert report["export_count"] == len(subject["exports"]) and report["full_linux_acceptance"] == "HOLD"
    return subject


def validate_cases(subject):
    rows = list(subject["cases"].selected_cases())
    assert rows, "A native campaign must not be empty"
    assert all(type(row["id"]) is str and row["id"] for row in rows)
    assert len({row["id"] for row in rows}) == len(rows)
    exports = {row["name"]: row for row in subject["exports"]}
    assert {row["entry"] for row in rows} == set(exports), "Every public export needs cases"
    for case in rows:
        export = exports[case["entry"]]
        codes = export["parameter_codes"]
        assert len(case["args"]) == len(codes)
        outputs = [index for index, code in enumerate(codes) if code == 7]
        assert outputs == ([] if case["output_index"] is None else [case["output_index"]])
        for value, code in zip(case["args"], codes):
            if code == 1:
                assert type(value) is int and 0 <= value < (1 << 64)
            else:
                assert isinstance(value, (bytes, bytearray))
        if export["result_code"] == 5:
            result, _ = subject["cases"].expected(case)
            assert type(result) is int and result in (0, 1)
    return rows


def guard(index, side, length):
    return bytes((101 + index * 19 + side * 73 + offset * 31) & 255 for offset in range(length))


def campaign_alignments(subject):
    if subject.get("name") == "bitmap_onto":
        return (0, 1, 2, 3, 4, 5, 6, 7)
    if subject.get("name") == "kstrtobool":
        return (0, 1, 2, 3, 4, 5, 6, 7)
    if subject.get("name") in ("kstrtoll", "kstrto32"):
        return (0, 1, 2, 3, 4, 5, 6, 7)
    if subject.get("name") == "kstrtoull":
        return (0, 1, 2, 3, 4, 5, 6, 7)
    if subject.get("name") == "nsecs_to_jiffies_hz":
        return (0, 1, 2, 3, 4, 5, 6, 7)
    if subject.get("name") == "clockevent_delta2ns":
        return (0, 1, 2, 3, 4, 5, 6, 7)
    if subject.get("name") == "jiffies64_to_units_hz":
        return (0, 1, 2, 3, 4, 5, 6, 7)
    if subject.get("name") == "jiffies_to_units_hz":
        return (0, 1, 2, 3, 4, 5, 6, 7)
    if subject.get("name") == "units_to_jiffies_hz":
        return (0, 1, 2, 3, 4, 5, 6, 7)
    if subject.get("name") == "jiffies_clock_hz":
        return (0, 1, 2, 3, 4, 5, 6, 7)
    if subject.get("name") == "clocksource_limits":
        return (0, 1, 2, 3, 4, 5, 6, 7)
    if subject.get("name") == "clock_mult_shift":
        return (0, 1, 2, 3, 4, 5, 6, 7)
    if subject.get("name") == "clocksource_cyc2ns":
        return (0, 1, 2, 3, 4, 5, 6, 7)
    return ALIGNMENTS if any(code in (6, 7) for row in subject["exports"]
                             for code in row["parameter_codes"]) else (0,)


class GuardedRoot:
    def __init__(self, index, payload, alignment):
        self.prefix = guard(index, 0, GUARD + alignment)
        self.suffix = guard(index, 1, GUARD)
        self.payload = bytes(payload)
        raw = self.prefix + self.payload + self.suffix
        self.owner = ctypes.create_string_buffer(raw, len(raw))
        assert bytes(self.owner) == raw
        self.base = ctypes.addressof(self.owner)
        self.address = self.base + len(self.prefix)
        assert self.address % 8 == alignment

    def observe(self, index):
        return {"index": index, "allocation_address": self.base, "address": self.address,
                "before_hex": (self.prefix + self.payload + self.suffix).hex(),
                "after_hex": bytes(self.owner).hex()}


def validate_observation(case, alignment, observation, subject):
    assert type(observation) is dict
    assert set(observation) == {"id", "entry", "alignment", "result", "arguments", "roots"}
    assert type(observation["id"]) is str and type(observation["entry"]) is str
    assert observation["id"] == case["id"] and observation["entry"] == case["entry"]
    assert type(observation["alignment"]) is int and observation["alignment"] == alignment
    arguments = observation["arguments"]
    assert type(arguments) is list and len(arguments) == len(case["args"])
    for encoded, value in zip(arguments, case["args"]):
        assert type(encoded) is dict
        if isinstance(value, int):
            assert set(encoded) == {"word"}
            assert type(encoded["word"]) is int and 0 <= encoded["word"] < (1 << 64)
            assert encoded["word"] == value
        else:
            assert set(encoded) == {"hex"}
            assert type(encoded["hex"]) is str and encoded["hex"] == bytes(value).hex()
    assert observation["arguments"] == encoded_arguments(case["args"])
    expected_result, expected_args = subject["cases"].expected(case)
    assert type(observation["result"]) is int and 0 <= observation["result"] < (1 << 64)
    assert observation["result"] == expected_result
    expected_indices = [index for index, value in enumerate(case["args"]) if not isinstance(value, int)]
    roots = observation["roots"]
    assert type(roots) is list and len(roots) == len(expected_indices)
    for row, expected_index in zip(roots, expected_indices):
        assert type(row) is dict
        assert set(row) == {"index", "allocation_address", "address", "before_hex", "after_hex"}
        assert type(row["index"]) is int and row["index"] == expected_index
        assert type(row["before_hex"]) is str and type(row["after_hex"]) is str
    assert [row["index"] for row in roots] == expected_indices
    spans = []
    total = 0
    for row in roots:
        index = row["index"]
        initial = bytes(case["args"][index])
        expected = bytes(expected_args[index])
        prefix, suffix = guard(index, 0, GUARD + alignment), guard(index, 1, GUARD)
        assert row["before_hex"] == (prefix + initial + suffix).hex()
        assert row["after_hex"] == (prefix + expected + suffix).hex()
        assert type(row["allocation_address"]) is int and 0 < row["allocation_address"] < (1 << 64)
        assert type(row["address"]) is int and row["address"] == row["allocation_address"] + len(prefix)
        assert row["address"] % 8 == alignment
        end = row["allocation_address"] + len(prefix) + len(initial) + len(suffix)
        assert end < (1 << 64)
        spans.append((row["allocation_address"], end))
        total += len(prefix) + len(expected) + len(suffix)
    spans.sort()
    assert all(left[1] <= right[0] for left, right in zip(spans, spans[1:]))
    return total


@contextlib.contextmanager
def loaded_exports(report, subject):
    path = Path(report["library"]["path"])
    parsed = elf(path.read_bytes())
    section = parsed["sections"][".text"]
    with sealed_objects([path], [report["library"]["sha256"]]) as snapshot:
        library = ctypes.CDLL(str(snapshot["paths"][0]))
        functions, bases, addresses = {}, set(), {}
        for row in subject["exports"]:
            name = row["name"]
            function = getattr(library, name)
            function.argtypes = parameter_ffi([KINDS[code] for code in row["parameter_codes"]])
            function.restype = ctypes.c_uint64
            address = ctypes.cast(function, ctypes.c_void_p).value
            assert address
            bases.add(address - parsed["symbols"][name]["value"])
            functions[name], addresses[name] = function, address
        assert len(bases) == 1
        base = bases.pop()
        loaded = {"load_base": base, "text_address": base + section["address"],
                  "text_bytes": section["size"], "text_sha256": sha(section["data"]),
                  "function_addresses": addresses, "sealed_input": True}
        assert ctypes.string_at(loaded["text_address"], section["size"]) == section["data"]
        yield functions, loaded
        assert ctypes.string_at(loaded["text_address"], section["size"]) == section["data"]
        verify_originals([path], snapshot["payloads"])


def append_json(stream, row):
    stream.write(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n")
    stream.flush()


def encoded_arguments(arguments):
    return [{"word": value} if isinstance(value, int) else {"hex": bytes(value).hex()}
            for value in arguments]


def run_host(output, build_report):
    output = fresh_output(output)
    build_report = Path(build_report).resolve()
    build_data = json.loads(build_report.read_bytes())
    subject = verify_build(build_data)
    rows = validate_cases(subject)
    alignments = campaign_alignments(subject)
    report = {"schema": HOST_SCHEMA, "status": "FAIL", "component": subject["name"],
              "output": str(output), "build_report": identity(build_report), "completed_calls": 0,
              "guest_executions": 0, "syscall_complete": False, "default_runtime_integrated": False,
              "full_linux_acceptance": "HOLD", "alignments": list(alignments)}
    save_json(output / "report.json", report)
    counts, compared = Counter(), 0
    try:
        with (output / "observations.jsonl").open("w") as observations, (output / "journal.jsonl").open("w") as journal:
            with loaded_exports(build_data, subject) as (functions, loaded):
                report["loaded"] = loaded
                for alignment in alignments:
                    for case in rows:
                        roots, arguments = {}, []
                        for index, value in enumerate(case["args"]):
                            if isinstance(value, int):
                                arguments.append(value)
                            else:
                                root = GuardedRoot(index, value, alignment)
                                roots[index] = root
                                arguments.extend((root.address, len(value)))
                        entry = {"id": case["id"], "entry": case["entry"], "alignment": alignment}
                        append_json(journal, {**entry, "event": "started"})
                        result = int(functions[case["entry"]](*arguments))
                        observed = {**entry, "result": result, "arguments": encoded_arguments(case["args"]),
                                    "roots": [root.observe(index) for index, root in roots.items()]}
                        append_json(observations, observed)
                        append_json(journal, {**entry, "event": "returned"})
                        report["completed_calls"] += 1
                        compared += validate_observation(case, alignment, observed, subject)
                        counts[case["entry"]] += 1
        verify_build(build_data)
        report.update(status="PASS", case_count=len(rows), calls_by_export=dict(counts),
                      complete_root_and_guard_bytes_compared=compared,
                      artifact_files=artifacts(output), native_library_loads=1)
    except BaseException as error:
        report.update(status="FAIL", error=repr(error))
        raise
    finally:
        save_json(output / "report.json", report)
    return report


@contextlib.contextmanager
def no_execution():
    active = [True]
    forbidden = {"subprocess.Popen", "ctypes.dlopen", "ctypes.call_function", "os.system", "os.fork",
                 "os.forkpty", "os.posix_spawn", "os.posix_spawnp", "os.exec", "os.spawn", "os.spawnv",
                 "os.spawnve", "os.spawnvp", "os.spawnvpe"}
    def audit(event, arguments):
        if active[0] and event in forbidden:
            raise AssertionError(("Replay must not execute", event))
    sys.addaudithook(audit)
    try:
        yield
    finally:
        active[0] = False


def verify_host(report_path):
    with no_execution():
        report_path = Path(report_path).resolve()
        report = json.loads(report_path.read_bytes())
        assert report["schema"] == HOST_SCHEMA and report["status"] == "PASS"
        assert identity(report["build_report"]["path"]) == report["build_report"]
        build_data = json.loads(Path(report["build_report"]["path"]).read_bytes())
        subject = verify_build(build_data)
        assert report["component"] == subject["name"]
        output = Path(report["output"])
        assert artifacts(output) == report["artifact_files"]
        rows = validate_cases(subject)
        alignments = campaign_alignments(subject)
        observations = [json.loads(line) for line in (output / "observations.jsonl").read_text().splitlines()]
        journal = [json.loads(line) for line in (output / "journal.jsonl").read_text().splitlines()]
        assert report["alignments"] == list(alignments)
        assert len(observations) == report["completed_calls"] == len(rows) * len(alignments)
        assert len(journal) == 2 * len(observations) and report["case_count"] == len(rows)
        counts, compared = Counter(), 0
        for index, (alignment, case) in enumerate((alignment, case) for alignment in alignments for case in rows):
            observed = observations[index]
            compared += validate_observation(case, alignment, observed, subject)
            entry = {"id": case["id"], "entry": case["entry"], "alignment": alignment}
            assert journal[2 * index] == {**entry, "event": "started"}
            assert journal[2 * index + 1] == {**entry, "event": "returned"}
            counts[case["entry"]] += 1
        assert report["calls_by_export"] == dict(counts)
        assert report["complete_root_and_guard_bytes_compared"] == compared
        parsed = elf(Path(build_data["library"]["path"]).read_bytes())
        section, loaded = parsed["sections"][".text"], report["loaded"]
        assert type(loaded["load_base"]) is int and loaded["load_base"] > 0
        assert loaded["text_address"] == loaded["load_base"] + section["address"]
        assert loaded["text_bytes"] == section["size"] and loaded["text_sha256"] == sha(section["data"])
        assert loaded["function_addresses"] == {row["name"]: loaded["load_base"] + parsed["symbols"][row["name"]]["value"]
                                                  for row in subject["exports"]}
        assert loaded["sealed_input"] is True and report["native_library_loads"] == 1
        assert report["guest_executions"] == 0 and report["syscall_complete"] is False
        assert report["default_runtime_integrated"] is False and report["full_linux_acceptance"] == "HOLD"
        return {"status": "SAVED_READBACK", "original_report": identity(report_path),
                "rechecked_calls": len(observations), "new_subject_calls": 0,
                "new_library_loads": 0, "new_compilers": 0, "new_decoders": 0,
                "full_linux_acceptance": "HOLD"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    build_parser = commands.add_parser("build")
    build_parser.add_argument("--component", choices=tuple(COMPONENTS), default="values")
    build_parser.add_argument("--core-compiler", type=Path, required=True)
    build_parser.add_argument("--disjoint-compiler-dir", type=Path, required=True)
    build_parser.add_argument("--output", type=Path, required=True)
    host_parser = commands.add_parser("run")
    host_parser.add_argument("--build-report", type=Path, required=True)
    host_parser.add_argument("--output", type=Path, required=True)
    replay_parser = commands.add_parser("verify")
    replay_parser.add_argument("--report", type=Path, required=True)
    replay_parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "build":
        result = build(args.output, args.component, args.core_compiler, args.disjoint_compiler_dir)
    elif args.command == "run":
        result = run_host(args.output, args.build_report)
    else:
        output = fresh_output(args.output)
        result = verify_host(args.report)
        save_json(output / "report.json", result)
    print(json.dumps({key: result[key] for key in ("status", "component", "export_count", "completed_calls",
        "rechecked_calls", "new_subject_calls", "full_linux_acceptance") if key in result}, sort_keys=True))


if __name__ == "__main__":
    main()
