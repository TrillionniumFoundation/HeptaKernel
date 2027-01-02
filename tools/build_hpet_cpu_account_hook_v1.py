#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile complete HIA providers and bind the fixed HPET/accounting images."""
from __future__ import annotations
import argparse, json, os, shutil, struct, sys, tempfile
from pathlib import Path

if sys.flags.optimize or not __debug__:
    raise SystemExit("Image qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
_CACHE = tempfile.TemporaryDirectory(prefix="hpet-account-source-")
sys.pycache_prefix = _CACHE.name
sys.dont_write_bytecode = True
_READS = set()

def audit(event, args):
    if event != "open" or not isinstance(args[0], (str, bytes, os.PathLike)):
        return
    path = Path(os.fsdecode(args[0])).resolve()
    if not path.is_relative_to(ROOT) or not path.is_file():
        return
    mode, flags = args[1:3]
    reading = ("r" in mode or "+" in mode) if isinstance(mode, str) else flags & os.O_ACCMODE != os.O_WRONLY
    if reading:
        assert path.suffix not in (".pyc", ".pyo")
        _READS.add(path)

sys.addaudithook(audit)
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import author_task_hpet_cpu_account_hook_v1 as hook
import bootstrap_hia_kernel as kernel
import bootstrap_hia_link_disjoint as disjoint
import build_hia_linux_vfs_dispatch as linking
import build_x86_hpet_counter_v1 as hardware
import check_stack_unsigned_core_arithmetic as stack
import task_cpu_clock_account_v1_build_support as original
from virtio_blk_legacy_support import elf, section_bytes_at
from hia_link_scalar_support import elf as object_elf

SCHEMA = "heptakernel.hpet-cpu-account-hook-build.v1"
CASES = {"zero": (0, 0), "high64": (0, 0x12345678fffffff0),
         "accounting-high-zero": (1, 0), "device-binding-refusal": (2, 0)}
EXPECTED = dict(pml4=0x200000, pdpt=0x201000, pd0=0x202000, pd3=0x203000,
                pt_hpet=0x204000, hpet_state=0x210000, sample_page=0x211000,
                hook_state=0x212000, configuration=0x213000, observer=0x214000,
                initial=0x215000, history=0x220000, boot_stack=0x240000,
                boot_top=0x250000, __kernel_end=0x250000)
identity, write_json, sha, command = hardware.identity, hardware.write_json, hardware.sha, hardware.command

def source_check():
    result = hook.check()
    hardware.source_inputs()
    original.source_binding()
    return result

def snapshot(output):
    paths = set(_READS)
    paths.add(Path(__file__).resolve())
    paths.update(ROOT / name for name in (
        "tests/fixtures/hpet_cpu_account_hook_v1.S", "tests/fixtures/hpet_cpu_account_hook_v1.ld",
        "tools/run_hpet_cpu_account_hook_v1.py", "tests/hpet_cpu_account_hook_v1_oracle.py"))
    rows = {}
    for path in sorted(paths):
        row = identity(path)
        name = str(path.relative_to(ROOT))
        destination = output / "source-inputs" / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(path.read_bytes())
        destination.chmod(row["mode"])
        assert identity(path) == row
        rows[name] = row
    return rows

def bind_objects(image, objects):
    section = image["sections"][".native"]
    complete, symbols = section["data"], image["symbols"]
    spans, bound, typed_metadata = [], {}, []
    for role, row in objects.items():
        raw = Path(row["path"]).read_bytes()
        assert sha(raw) == row["sha256"]
        obj = object_elf(raw)
        text = obj["sections"][".text"]
        exports = {name: item for name, item in obj["symbols"].items()
                   if item["info"] == 18 and item["section"] == text["index"]}
        assert exports
        offsets = {symbols[name]["value"] - item["value"] for name, item in exports.items()}
        assert len(offsets) == 1
        base = offsets.pop()
        expected, calls = bytearray(text["data"]), []
        reloc = obj["sections"][".rela.text"]["data"]
        for at in range(0, len(reloc), 24):
            slot, info, addend = struct.unpack_from("<QQq", reloc, at)
            name = obj["records"][info >> 32]["name"]
            assert info & 0xffffffff == 4 and addend == -4
            assert expected[slot - 1] == 0xe8 and expected[slot:slot + 4] == bytes(4)
            delta = symbols[name]["value"] + addend - base - slot
            struct.pack_into("<i", expected, slot, delta)
            calls.append(dict(offset=slot, target=name, displacement=delta))
        offset = base - section["address"]
        assert 0 <= offset and complete[offset:offset + len(expected)] == expected
        for name, item in exports.items():
            assert symbols[name]["size"] == item["size"] and symbols[name]["info"] == 18
        spans.append((base, base + len(expected)))
        if ".hia.abi" in obj["sections"]:
            typed_metadata.append((base, obj["sections"][".hia.abi"]["data"]))
        else:
            assert role == "hpet" and set(exports) == {"f0", "f1"}
        bound[role] = dict(object=row, base=base, complete_text_bytes=len(expected),
                           complete_linked_sha256=sha(expected), exports=sorted(exports), relocations=calls)
    spans.sort()
    assert spans[0][0] == section["address"] and spans[-1][1] == section["address"] + len(complete)
    padding = []
    nops = [bytes.fromhex(x) for x in ("90", "6690", "0f1f00", "0f1f4000", "0f1f440000",
            "660f1f440000", "0f1f8000000000", "0f1f840000000000", "660f1f840000000000", "662e0f1f840000000000")]
    for left, right in zip(spans, spans[1:]):
        assert left[1] <= right[0] and right[0] - left[1] <= 15
        gap = complete[left[1] - section["address"]:right[0] - section["address"]]
        remaining = gap
        while remaining:
            candidates = [word for word in nops if remaining.startswith(word)]
            assert candidates, gap.hex()
            remaining = remaining[len(max(candidates, key=len)):]
        padding.append(dict(address=left[1], bytes=len(gap), hex=gap.hex()))
    metadata = b"".join(raw for base, raw in sorted(typed_metadata))
    assert image["sections"][".hia.abi"]["data"] == metadata
    assert not any(name and row["section"] == 0 for name, row in symbols.items())
    return dict(objects=bound, padding=padding, complete_text_sha256=sha(complete),
                complete_text_bytes=len(complete), complete_object_count=len(objects), metadata_bytes=len(metadata))

def image_binding(directory, objects):
    image64, image32 = directory / "image64.elf", directory / "image.elf"
    a, b = elf(image64.read_bytes()), elf(image32.read_bytes())
    assert (a["bits"], a["kind"], b["bits"], b["kind"]) == (64, 2, 32, 2)
    symbols = {name: row["value"] for name, row in a["symbols"].items()}
    assert all(symbols[name] == value for name, value in EXPECTED.items())
    assert a["entry"] == b["entry"] == symbols["_start"]
    assert set(a["symbols"]) == set(b["symbols"])
    for name, row in a["symbols"].items():
        other = b["symbols"][name]
        assert all(row[key] == other[key] for key in ("name", "info", "other", "section", "size"))
        assert other["value"] == (row["value"] & 0xffffffff if row["section"] == 65521 else row["value"])
    for name, section in a["sections"].items():
        if section["flags"] & 2:
            assert all(section[key] == b["sections"][name][key]
                       for key in ("type", "flags", "address", "size", "alignment", "data"))
    bound = bind_objects(a, objects)
    assert bound == bind_objects(b, objects)
    native = a["sections"][".native"]
    instructions = hardware.parse_decoding(native["data"], native["address"], (directory / "native-decode.stdout").read_text())
    exports = [name for row in bound["objects"].values() for name in row["exports"]]
    roots = {}
    for name in exports:
        analyzer = stack.Analyzer(instructions, [(native["address"], native["address"] + native["size"])], symbols, -1, 65536)
        root = analyzer.function(symbols[name])
        assert root["return_sites"] and not analyzer.handoff_sites
        required = 3 * (root["bytes"] + 8) + 4096
        assert required <= 65536 - 512, (name, required)
        roots[name] = dict(bound=root, required_bytes=required, reachable_functions=len(analyzer.functions),
                           traps=sorted(analyzer.trap_sites), arithmetic_traps=sorted(analyzer.arithmetic_trap_sites))
    start, finish = symbols["long64"], symbols["fixture_code_end"]
    fixture = section_bytes_at(a, start, finish - start)
    decoded = hardware.parse_decoding(fixture, start, (directory / "fixture-decode.stdout").read_text())
    calls, initializations = [], 0
    for address, ins in decoded.items():
        if ins.operation == "call":
            target = stack.direct_target(ins)
            assert target in {symbols[name] for name in exports + ["observe_counter", "observe_timers"]}
            calls.append(dict(site=address, target=target))
        destination = ins.operands.split(",", 1)[0]
        if destination in stack.SP_NAMES and ins.operation not in stack.READ_ONLY:
            assert ins.operation == "mov" and ins.operands == "rsp,0x250000"
            initializations += 1
        if ins.operation in ("push", "pop", "pushf", "leave"):
            assert (ins.operation, ins.operands, ins.raw) in (("pushf", "", b"\x9c"), ("pop", "rax", b"\x58"))
    assert initializations == 1
    policy = stack.load_policy()
    assert policy["minimum_capacity_multiple"] == 3 and policy["additional_reserve_bytes"] == 4096
    loads = [row for row in a["segments"] if row["type"] == 1]
    assert len(loads) == 2 and [row["flags"] for row in loads] == [5, 6]
    assert loads[0]["physical"] == 0x100000 and loads[0]["physical"] + loads[0]["memory_bytes"] < 0x1f0000
    assert loads[1]["physical"] == 0x200000 and loads[1]["memory_bytes"] == 0x50000 and loads[1]["file_bytes"] == 0
    for left, right in zip(loads, [row for row in b["segments"] if row["type"] == 1]):
        assert all(left[key] == right[key] for key in ("flags", "physical", "address", "memory_bytes", "file_bytes"))
    assert a["sections"][".multiboot"]["offset"] < 8192
    assert sum(struct.unpack("<3I", a["sections"][".multiboot"]["data"])) & 0xffffffff == 0
    return dict(image64=identity(image64), image=identity(image32), symbols=symbols, binding=bound,
                stack=dict(roots=roots, fixture_calls=calls, capacity=65536, bottom_guard=512,
                           reserve=4096, margin=3, required_bytes=max(row["required_bytes"] for row in roots.values()),
                           full_synchronous_native_graph_and_fixture_checked=True, asynchronous_stack_qualified=False),
                mode=CASES[directory.name][0], seed=CASES[directory.name][1])

def verify(path):
    path = Path(path).resolve()
    saved = json.loads(path.read_bytes())
    assert saved["schema"] == SCHEMA and saved["status"] == "BUILT"
    assert saved["hook"] == source_check()
    for name, row in saved["source_inputs"].items():
        assert identity(ROOT / name) == row
        assert (path.parent / "source-inputs" / name).read_bytes() == (ROOT / name).read_bytes()
    for row in saved["artifacts"]:
        assert identity(row["path"]) == row
    for row in saved["compilers"].values():
        assert identity(row["path"]) == row
    for row in saved["tools"].values():
        assert identity(row["path"]) == row
    assert kernel.validate_compiler(Path(saved["compilers"]["kernel"]["path"]).parent) == saved["kernel_qualification"]
    assert disjoint.validate_compiler(Path(saved["compilers"]["disjoint"]["path"]).parent) == saved["disjoint_qualification"]
    for name in CASES:
        selected = saved["controlled_objects"] if name == "accounting-high-zero" else saved["objects"]
        assert image_binding(path.parent / name, selected) == saved["images"][name]
    return saved

def build(output, core, disjoint_dir, kernel_dir):
    output = Path(output).resolve()
    assert not output.is_relative_to(ROOT)
    output.mkdir(parents=True, exist_ok=False)
    checked = source_check()
    core, disjoint_dir, kernel_dir = map(lambda p: Path(p).resolve(), (core, disjoint_dir, kernel_dir))
    assert sha(core.read_bytes()) == json.loads((ROOT / "compatibility/hia-toolchain-lock.json").read_bytes())["compiler_sha256"]
    dq, kq = disjoint.validate_compiler(disjoint_dir), kernel.validate_compiler(kernel_dir)
    objects_dir = output / "objects"
    objects_dir.mkdir()
    objects = {}
    for role in original.ROLES:
        row = original.compile_source(objects_dir, disjoint_dir / "compiler-rebuilt-2", original.component_source(role), role)
        original.inspect_object(row, role)
        objects[role] = identity(Path(row["path"]))
    new = linking.strict.compile_twice(disjoint_dir / "compiler-rebuilt-2", objects_dir, "hpet-cpu-account-hook-v1", (ROOT / hook.SOURCE).read_bytes())
    objects["hook"] = identity(Path(new["path"]))
    normal_admission = output / "ordinary-admission"
    normal_admission.mkdir()
    graph = linking.admit_and_link(core, normal_admission, [Path(row["path"]) for row in objects.values()], exported=hook.EXPORT,
                                   expected_object_sha256=[row["sha256"] for row in objects.values()])
    controlled = dict(objects)
    control_dir = output / "control-objects"
    control = original.compile_source(control_dir, disjoint_dir / "compiler-rebuilt-2",
                                      original.component_source("publication", "publication-high-zero"), "publication")
    original.inspect_object(control, "publication")
    controlled["publication"] = identity(Path(control["path"]))
    control_admission = output / "controlled-admission"
    control_admission.mkdir()
    control_graph = linking.admit_and_link(core, control_admission, [Path(row["path"]) for row in controlled.values()], exported=hook.EXPORT,
                                         expected_object_sha256=[row["sha256"] for row in controlled.values()])
    privileged = kernel_dir / "compiler-rebuilt-2"
    for repeat in (1, 2):
        raw = command(objects_dir, f"hpet-compile-{repeat}", [privileged], data=(ROOT / "src/x86_hpet_counter_v1.hepta").read_bytes(), env={"PATH": ""})
        (objects_dir / f"hpet-{repeat}.o").write_bytes(raw)
    assert (objects_dir / "hpet-1.o").read_bytes() == (objects_dir / "hpet-2.o").read_bytes()
    hardware.object_binding((objects_dir / "hpet-1.o").read_bytes())
    objects["hpet"] = controlled["hpet"] = identity(objects_dir / "hpet-1.o")
    binaries = {name: Path(shutil.which(name)).resolve() for name in ("as", "ld", "objcopy", "objdump")}
    images = {}
    for name, (mode, seed) in CASES.items():
        directory = output / name
        directory.mkdir()
        selected = controlled if mode == 1 else objects
        command(directory, "assemble", [binaries["as"], "--64", "--defsym", f"MODE={mode}", "--defsym", f"COUNTER_SEED={seed}",
                "-o", directory / "fixture.o", ROOT / "tests/fixtures/hpet_cpu_account_hook_v1.S"])
        command(directory, "link", [binaries["ld"], "-m", "elf_x86_64", "--build-id=none", "-T", ROOT / "tests/fixtures/hpet_cpu_account_hook_v1.ld",
                "-o", directory / "image64.elf", directory / "fixture.o", *[row["path"] for row in selected.values()]])
        command(directory, "convert", [binaries["objcopy"], "-O", "elf32-i386", directory / "image64.elf", directory / "image.elf"])
        parsed = elf((directory / "image64.elf").read_bytes())
        native = parsed["sections"][".native"]
        hardware.decode_file(directory, "native-decode", native["data"], native["address"], binaries["objdump"])
        symbols = parsed["symbols"]
        start, finish = symbols["long64"]["value"], symbols["fixture_code_end"]["value"]
        hardware.decode_file(directory, "fixture-decode", section_bytes_at(parsed, start, finish - start), start, binaries["objdump"])
        images[name] = image_binding(directory, selected)
    saved = dict(schema=SCHEMA, status="BUILT", hook=checked, objects=objects, controlled_objects=controlled,
                 ordinary_admission=graph, controlled_admission=control_graph,
                 kernel_qualification=kq, disjoint_qualification=dq,
                 compilers=dict(core=identity(core), disjoint=identity(disjoint_dir / "compiler-rebuilt-2"), kernel=identity(privileged)),
                 tools={name: identity(path) for name, path in binaries.items()}, images=images,
                 source_inputs=snapshot(output), native_subject_calls=0, guest_executions=0,
                 control="Complete accounting publisher success return changed to 2^32 after all original stores",
                 production_runtime_adopted=False, full_linux_acceptance="HOLD")
    saved["artifacts"] = [identity(path) for path in sorted(output.rglob("*"))
                          if path.is_file() and not path.is_relative_to(output / "source-inputs")]
    write_json(output / "report.json", saved)
    try:
        verify(output / "report.json")
    except BaseException as error:
        saved.update(status="BUILD_VERIFICATION_FAILED", verification_error=repr(error))
        write_json(output / "report.json", saved)
        raise
    return saved

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--core-compiler", type=Path)
    parser.add_argument("--disjoint-compiler-dir", type=Path)
    parser.add_argument("--kernel-compiler-dir", type=Path)
    parser.add_argument("--verify", type=Path)
    args = parser.parse_args()
    saved = verify(args.verify) if args.verify else build(args.output, args.core_compiler, args.disjoint_compiler_dir, args.kernel_compiler_dir)
    print(json.dumps(dict(status=saved["status"], complete_objects=9,
                         maximum_stack=max(row["stack"]["required_bytes"] for row in saved["images"].values()),
                         guest_executions=0, native_subject_calls=0), sort_keys=True))

if __name__ == "__main__":
    main()
