#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile and bind the complete times/CLOCK64 ordinary HIA graph."""
from __future__ import annotations
import ast
import hashlib
import json
from pathlib import Path
import shutil
import struct
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit("Native times qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import author_task_times_values_v1 as author
import bootstrap_hia_link_disjoint as disjoint
import build_hia_linux_vfs_dispatch as linking
import check_stack_unsigned_core_arithmetic as stack
from hia_link_scalar_support import elf
from hia_link_views_support import abi_records
EXPORT = "native_task_times_values_v1"
PROVIDER = "native_linux_jiffies_64_to_clock_t_hz_v1"
SOURCE = ROOT / "src/task_times_values_v1.hepta"
CLOCK = ROOT / "src/linux_jiffies_clock_hz_v1.hepta"
ABI = ROOT / "compatibility/native-task-times-values-v1-abi.json"
FIXTURES = ROOT / "tests/task_times_values_v1_boundary_cases.json"
ROLES = ("times", "clock")
SCHEMA = "heptakernel.task-times-values-v1.native-build.v1"

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))

def write_json(path, value):
    path = Path(path)
    raw = (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()
    path.write_bytes(raw)
    assert path.read_bytes() == raw

def source_paths():
    """Local Python import closure and explicit non-Python build inputs."""
    paths = set(author.source_paths()) | set(disjoint.input_paths())
    paths.update(linking.prelink_input_paths())
    paths.update(stack.source_paths())
    paths.update((Path(__file__).resolve(), FIXTURES,
                  ROOT / "tests/task_times_values_v1_reference.py",
                  ROOT / "tests/test_task_times_values_v1_native.py"))
    pending, seen = list(paths), set()
    while pending:
        path = pending.pop().resolve()
        assert path.is_relative_to(ROOT) and path.is_file() and not path.is_symlink(), path
        if path in seen:
            continue
        seen.add(path)
        if path.suffix != ".py":
            continue
        names = set()
        for node in ast.walk(ast.parse(path.read_bytes(), filename=str(path))):
            if isinstance(node, ast.Import):
                names.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names.add(node.module.split(".")[0])
        for name in names:
            for directory in (ROOT, ROOT / "tests", ROOT / "tools"):
                for candidate in (directory / (name + ".py"), directory / name / "__init__.py"):
                    if candidate.is_file():
                        pending.append(candidate)
    return sorted(seen)

def save_sources(output):
    rows = {}
    for path in source_paths():
        name = str(path.relative_to(ROOT))
        raw = path.read_bytes()
        target = Path(output) / "inputs" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
        rows[name] = dict(bytes=len(raw), sha256=sha(raw))
    return rows

def verify_sources(output, rows):
    assert set(rows) == {str(p.relative_to(ROOT)) for p in source_paths()}
    for name, expected in rows.items():
        raw = (ROOT / name).read_bytes()
        assert raw == (Path(output) / "inputs" / name).read_bytes(), name
        assert dict(bytes=len(raw), sha256=sha(raw)) == expected, name

def source_binding():
    receipt = author.check(ROOT)
    assert receipt["status"] == "PASS_SOURCE_ONLY"
    assert SOURCE.read_text() == author.generate(ROOT)
    fixtures = json.loads(FIXTURES.read_bytes())
    assert fixtures["case_count"] == len(fixtures["cases"]) == 94
    assert fixtures["component"]["HIA"]["sha256"] == sha(SOURCE.read_bytes())
    assert fixtures["component"]["ABI"]["sha256"] == sha(ABI.read_bytes())
    reference = ROOT / fixtures["reference"]["path"]
    assert fixtures["reference"]["sha256"] == sha(reference.read_bytes())
    return receipt

def inspect_object(row, role):
    raw = Path(row["path"]).read_bytes()
    assert sha(raw) == row["object_sha256"]
    parsed = elf(raw)
    text = parsed["sections"][".text"]
    assert (text["size"], sha(text["data"])) == (row["text_bytes"], row["text_sha256"])
    exports = {name: symbol for name, symbol in parsed["symbols"].items()
               if symbol["info"] == 18 and symbol["section"] == text["index"]}
    expected_exports = [EXPORT] if role == "times" else CLOCK.read_text().splitlines()[1][8:-1].split(",")
    assert set(exports) == set(expected_exports)
    records = abi_records(Path(row["path"]))
    assert records == row["abi"]
    normal = [[r[k] for k in ("name", "kind", "parameters", "result", "effects",
                              "register_words", "calls", "contract")] for r in records]
    expected = ([[EXPORT, 2, [6, 6, 7], 1, 14, 6, 0, 1],
                 [PROVIDER, 1, [1, 1, 7], 1, 12, 4, 2, 1]] if role == "times" else
                [[name, 2, [1, 1, 7], 1, 12, 4, 0, 1] for name in expected_exports])
    assert normal == expected, (role, normal)
    undefined = {name for name, row in parsed["symbols"].items() if name and row["section"] == 0}
    assert undefined == ({PROVIDER} if role == "times" else set())
    meta = parsed["sections"][".hia.abi"]
    assert (meta["type"], meta["flags"], meta["alignment"], meta["size"]) == (1, 0, 8, 32 + 320 * len(records))
    assert meta["data"][:8] == b"HIALVW01"
    return parsed, exports

def text_binding(objects, library):
    assert set(objects) == set(ROLES)
    final = elf(Path(library).read_bytes())
    text = final["sections"][".text"]
    bindings, spans, all_exports = {}, [], set()
    for role in ROLES:
        row = objects[role]
        parsed, exports = inspect_object(row, role)
        old = parsed["sections"][".text"]
        bases = {final["symbols"][name]["value"] - symbol["value"] for name, symbol in exports.items()}
        assert len(bases) == 1
        base = bases.pop()
        offset = base - text["address"]
        assert 0 <= offset and offset + old["size"] <= text["size"]
        expected = bytearray(old["data"])
        reloc = parsed["sections"][".rela.text"]
        calls = []
        for at in range(0, reloc["size"], 24):
            slot, info, addend = struct.unpack_from("<QQq", reloc["data"], at)
            name = parsed["records"][info >> 32]["name"]
            assert info & 0xffffffff == 4 and addend == -4
            assert role == "times" and name == PROVIDER
            assert 1 <= slot and slot + 4 <= len(expected)
            assert expected[slot - 1] == 0xe8 and expected[slot:slot + 4] == bytes(4)
            delta = final["symbols"][name]["value"] + addend - base - slot
            assert -(1 << 31) <= delta < (1 << 31)
            struct.pack_into("<i", expected, slot, delta)
            calls.append(dict(offset=slot, target=name, displacement=delta))
        assert len(calls) == (2 if role == "times" else 0)
        assert text["data"][offset:offset + len(expected)] == expected
        for name, symbol in exports.items():
            assert final["symbols"][name]["info"] == 18 and final["symbols"][name]["size"] == symbol["size"]
        assert not all_exports.intersection(exports)
        all_exports.update(exports)
        spans.append((base, base + len(expected)))
        bindings[role] = dict(object_sha256=row["object_sha256"], text_sha256=sha(expected),
                              text_bytes=len(expected), relocations=calls, exports=sorted(exports))
    spans.sort()
    assert all(a[1] <= b[0] for a, b in zip(spans, spans[1:]))
    assert len(all_exports) == 5
    assert {n for n, s in final["symbols"].items() if s["info"] == 18 and s["section"] == text["index"]} == all_exports
    assert not {n for n, s in final["symbols"].items() if n and s["section"] == 0}
    assert ".rela.dyn" not in final["sections"] and ".rela.plt" not in final["sections"]
    assert final["sections"][".hia.abi"]["data"] == b"".join(
        elf(Path(objects[role]["path"]).read_bytes())["sections"][".hia.abi"]["data"] for role in ROLES)
    return bindings

def measure_stack(library):
    before = identity(library)
    parsed = elf(Path(library).read_bytes())
    text = parsed["sections"][".text"]
    symbols = {n: s["value"] for n, s in parsed["symbols"].items()}
    exports = [n for n, s in parsed["symbols"].items() if s["info"] == 18 and s["section"] == text["index"]]
    decoder = Path(shutil.which("objdump")).resolve()
    policy = stack.load_policy()
    assert (policy["minimum_capacity_multiple"], policy["additional_reserve_bytes"]) == (3, 4096)
    instructions = stack.decode(text["data"], text["address"], decoder)
    measurements = {}
    for name in exports:
        analyzer = stack.Analyzer(instructions, [(text["address"], text["address"] + text["size"])], symbols, -1, 65536)
        bound = analyzer.function(symbols[name])
        assert bound["return_sites"] > 0 and not analyzer.handoff_sites
        required = 3 * (bound["bytes"] + 8) + 4096
        assert required <= 65536, (name, required)
        measurements[name] = dict(entry_inclusive_bytes=bound["bytes"] + 8,
                                  required_stack_bytes=required, chain=bound["chain"],
                                  reachable_functions=len(analyzer.functions))
    assert identity(library) == before
    return dict(exports=measurements, fixed_stack_bytes=65536,
                minimum_capacity_multiple=3, additional_reserve_bytes=4096,
                maximum_required_bytes=max(x["required_stack_bytes"] for x in measurements.values()),
                decoder=identity(decoder), full_runtime_stack_qualified=False)

def build(output, core_compiler, compiler_dir, *, times_source=None, clock_source=None):
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    core, compiler_dir = Path(core_compiler).resolve(), Path(compiler_dir).resolve()
    source_binding()
    assert sha(core.read_bytes()) == json.loads((ROOT / "compatibility/hia-toolchain-lock.json").read_bytes())["compiler_sha256"]
    qualification = disjoint.validate_compiler(compiler_dir)
    compiler = compiler_dir / "compiler-rebuilt-2"
    original_sources = dict(times=SOURCE.read_bytes(), clock=CLOCK.read_bytes())
    sources = dict(times=times_source if times_source is not None else original_sources["times"],
                   clock=clock_source if clock_source is not None else original_sources["clock"])
    report = dict(schema=SCHEMA, status="FAIL", output=str(output),
                  control=times_source is not None or clock_source is not None,
                  core=identity(core), compiler=identity(compiler), compiler_qualification=qualification)
    write_json(output / "report.json", report)
    try:
        objects_dir = output / "objects"
        objects_dir.mkdir()
        objects = {role: linking.strict.compile_twice(compiler, objects_dir, role, sources[role]) for role in ROLES}
        for role in ROLES:
            inspect_object(objects[role], role)
        admission = output / "admission"
        admission.mkdir()
        graph = linking.admit_and_link(core, admission, [Path(objects[r]["path"]) for r in ROLES],
                                       exported=EXPORT, expected_object_sha256=[objects[r]["object_sha256"] for r in ROLES])
        gate = graph["prelink"]
        assert (gate["code"], gate["objects"], gate["records"], gate["relocations"]) == (0, 2, 6, 2)
        library = Path(graph["linked"]["path"])
        report.update(status="COMPILED", objects=objects, graph=graph, library=identity(library),
                      text_binding=text_binding(objects, library), stack=measure_stack(library),
                      component_compile_invocations=4, subject_calls=0, guest_calls=0)
        assert dict(times=SOURCE.read_bytes(), clock=CLOCK.read_bytes()) == original_sources
        assert report["core"] == identity(core) and report["compiler"] == identity(compiler)
    except BaseException as error:
        report["error"] = repr(error)
        write_json(output / "report.json", report)
        raise
    write_json(output / "report.json", report)
    return report

def verify_build(report, *, decode=True):
    """No library load or target execution; ELF/ABI and optional static decode."""
    assert report["schema"] == SCHEMA and report["status"] == "COMPILED"
    gate = report["graph"]["prelink"]
    assert (gate["code"], gate["objects"], gate["records"], gate["relocations"]) == (0, 2, 6, 2)
    assert report["core"] == identity(report["core"]["path"])
    assert report["compiler"] == identity(report["compiler"]["path"])
    assert report["compiler"]["sha256"] == disjoint.load_lock()["compiler_sha256"]
    assert report["core"]["sha256"] == json.loads((ROOT / "compatibility/hia-toolchain-lock.json").read_bytes())["compiler_sha256"]
    assert report["library"] == identity(report["library"]["path"])
    for role in ROLES:
        row = report["objects"][role]
        inspect_object(row, role)
        path, raw = Path(row["path"]), Path(row["path"]).read_bytes()
        source = path.with_suffix(".hepta").read_bytes()
        assert sha(source) == row["source_sha256"]
        if not report["control"]:
            assert source == (SOURCE if role == "times" else CLOCK).read_bytes()
        for index in range(2):
            assert path.with_name(path.stem + f".compile-{index}.stdout").read_bytes() == raw
            assert path.with_name(path.stem + f".compile-{index}.stderr").read_bytes() == b""
        assert row["compiler_sha256"] == report["compiler"]["sha256"]
    assert report["text_binding"] == text_binding(report["objects"], report["library"]["path"])
    if decode:
        assert report["stack"] == measure_stack(report["library"]["path"])
    gate = report["graph"]["prelink"]
    admission = Path(report["output"]) / "admission"
    for name, field in (("bundle.bin", "input_sha256"), ("gate-output.bin", "output_sha256"),
                        ("gate-workspace.bin", "workspace_sha256")):
        assert sha((admission / name).read_bytes()) == gate[field]
    assert (admission / "bundle.bin").read_bytes() == linking.bundle(
        [Path(report["objects"][role]["path"]).read_bytes() for role in ROLES])
    assert gate["linux_memfd_seals"] == 15
    assert gate["admitted_object_sha256"] == [report["objects"][role]["object_sha256"] for role in ROLES]
    answer = (admission / "gate-output.bin").read_bytes()
    assert len(answer) == 256 and answer[:8] == b"HIALVO01"
    assert struct.unpack_from("<3Q", answer, 8) == (2, 6, 2)
    order = list(struct.unpack_from("<2Q", answer, 32))
    assert sorted(order) == [0, 1] and order == gate["order"]
    assert answer[48:] == bytes(208)
    return report
