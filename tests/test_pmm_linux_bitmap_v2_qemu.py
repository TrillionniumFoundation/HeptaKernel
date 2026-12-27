#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build exact Linux-bitmap PMM guest images and verify actual saved guest returns."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tarfile

if sys.flags.optimize or not __debug__:
    raise SystemExit("PMM qualification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
import author_pmm_linux_bitmap_v2_guest as author
import test_pmm_contiguous_qemu as original
import pmm_contiguous_linux_bitmap_v2_native_support as native
import pmm_linux_bitmap_v2_trace as trace
import check_stack_unsigned_core_arithmetic as stack
from hia_link_scalar_support import elf
from virtio_blk_legacy_support import elf as image_elf
from run_pmm_linux_bitmap_v2_guest import identity, save, check_file

SCHEMA = "heptakernel.pmm-linux-bitmap-v2-guest-build.v1"
SOURCE = ROOT / "src/pmm_contiguous_linux_bitmap_v2.hepta"
FIXTURE = ROOT / "tests/fixtures/pmm_linux_bitmap_v2.S"
SPECS = {"pmm_contiguous": dict(parameters=[6, 7, 7], effects=14)}
PAYLOAD_SOURCES = ("tools/run_pmm_linux_bitmap_v2_guest.py", "tests/pmm_linux_bitmap_v2_trace.py",
                   "tests/test_pmm_contiguous_qemu.py", "tests/test_pmm_contiguous.py")
SOURCE_INPUTS = (
    "arch/x86_64/linker.ld", "compatibility/disk-init-boot-stack-abi.json",
    "compatibility/hia-toolchain-lock.json", "compatibility/hia-view-prelink24-lock.json",
    "src/e820_region.hepta", "src/hia_view_prelink24.hepta", "src/pmm_contiguous_linux_bitmap_v2.hepta",
    "tests/fixtures/pmm_contiguous.S", "tests/fixtures/pmm_linux_bitmap_v2.S",
    "tests/hia_link_scalar_support.py", "tests/hia_link_views_support.py",
    "tests/pmm_contiguous_linux_bitmap_v2_native_support.py", "tests/pmm_linux_bitmap_v2_trace.py",
    "tests/test_hia_link_scalar.py", "tests/test_pmm_contiguous.py", "tests/test_pmm_contiguous_qemu.py",
    "tests/test_pmm_linux_bitmap_v2_qemu.py", "tests/vfs_exec_io_syscall_support.py",
    "tests/vfs_exec_pio_syscall_support.py", "tests/vfs_io_syscall_support.py",
    "tests/vfs_lifecycle_syscall_support.py", "tests/vfs_scalar_syscall_support.py",
    "tests/virtio_blk_legacy_support.py", "tools/author_pmm_linux_bitmap_v2_guest.py",
    "tools/bootstrap_hia_kernel.py", "tools/bootstrap_hia_link_disjoint.py",
    "tools/bootstrap_hia_link_scalar.py", "tools/bootstrap_hia_link_views.py",
    "tools/build_hia_vfs_linked_io.py", "tools/check_stack_unsigned_core_arithmetic.py",
    "tools/hia_object_snapshot.py", "tools/hia_ordinary_elf.py", "tools/hia_view_prelink24.py",
    "tools/run_pmm_linux_bitmap_v2_guest.py",
)
BUILD_ARTIFACTS = frozenset((
    "admission/bundle.bin", "admission/gate-output.bin", "admission/gate-workspace.bin",
    "admission/gate.hepta", "admission/gate.o", "admission/gate.so", "admission/gate.stderr",
    "admission/gate.stdout", "link.json", "link.stderr", "link.stdout",
    "objects/subject.compile-0.stderr", "objects/subject.compile-0.stdout",
    "objects/subject.compile-1.stderr", "objects/subject.compile-1.stdout",
    "objects/subject.hepta", "objects/subject.o", "subject.so",
))


def input_paths():
    return {name: ROOT / name for name in SOURCE_INPUTS}


def mutant_sources():
    source = SOURCE.read_text()
    changes = (
        ("inverted-bitmap-detected", (("select(cb_alloc,cb_set,cb_cleared)",
                                        "select(cb_alloc,cb_cleared,cb_set)"),)),
        ("relative-pfn-alignment-detected", (
            ("int.add.wrap(za_align_absolute,za_align_mask)", "int.add.wrap(za_align_pos,za_align_mask)"),
            ("int.sub.wrap(za_align_rounded,za_align_pfn)", "bit.or(za_align_rounded,za_align_rounded)"))),
        ("skips-interval-validation-detected", (("compare.gt(za_back_cursor,za_back_first)",
                                                "compare.lt(za_back_cursor,za_back_first)"),)),
        ("reserved-release-detected", (("compare.ge(ustart,u_prefix)",
                                         "compare.ge(u_pages,u_prefix)"),)),
    )
    for name, replacements in changes:
        changed = source
        for before, after in replacements:
            assert changed.count(before) == 1
            changed = changed.replace(before, after)
        yield name, changed.encode()


def native_stack(obj, entry, decoder):
    parsed = elf(Path(obj).read_bytes())
    section = parsed["sections"][".text"]
    instructions = stack.decode(section["data"], section["address"], decoder)
    symbols = {name: row["value"] for name, row in parsed["symbols"].items()}
    analyzer = stack.Analyzer(instructions, [(section["address"], section["address"] + section["size"])],
                              symbols, -1, 65536)
    bound = analyzer.function(symbols[entry])
    policy = stack.load_policy()
    required = policy["minimum_capacity_multiple"] * (bound["bytes"] + 8) + policy["additional_reserve_bytes"]
    assert required <= 65536 and bound["return_sites"] > 0 and not analyzer.handoff_sites
    return dict(body_bytes=bound["bytes"], required_stack_bytes=required)


def image_binding(guest, image, objects, decoder):
    linked, wrapped = image_elf(Path(guest).read_bytes()), image_elf(Path(image).read_bytes())
    section, other = linked["sections"][".text"], wrapped["sections"][".text"]
    assert section["data"] == other["data"] and section["address"] == other["address"]
    symbols = {name: row["value"] for name, row in linked["symbols"].items()}
    assert linked["entry"] == wrapped["entry"] == symbols["_start"]
    assert symbols["__kernel_end"] <= 0x400000 < original.BASE
    assert symbols["stack_top"] - symbols["stack"] == 131072
    assert symbols["stack"] % 16 == symbols["stack_top"] % 16 == 0
    bindings, ranges, needs = {}, [], []
    for role, obj, renamed, old_entry, new_entry in objects:
        parsed, renamed_parsed = elf(Path(obj).read_bytes()), elf(Path(renamed).read_bytes())
        raw = parsed["sections"][".text"]["data"]
        assert raw == renamed_parsed["sections"][".text"]["data"]
        start = symbols[new_entry] - section["address"] - parsed["symbols"][old_entry]["value"]
        assert start >= 0 and section["data"][start:start + len(raw)] == raw
        assert section["data"].count(raw) == 1
        bound = native_stack(obj, old_entry, decoder)
        bindings[role] = dict(object=identity(obj), renamed_object=identity(renamed),
                              text_sha256=hashlib.sha256(raw).hexdigest(), text_bytes=len(raw),
                              linked_text_offset=start, original_entry=old_entry, linked_entry=new_entry,
                              stack=bound)
        ranges.append((start, start + len(raw)))
        needs.append(bound["required_stack_bytes"])
    ranges.sort()
    assert all(left[1] <= right[0] for left, right in zip(ranges, ranges[1:]))
    # The frozen inline observer establishes RSP once and contains exactly two
    # direct CALL sites, without pushes or a secondary observer call chain.
    start, stop = symbols["long64"], section["address"] + ranges[0][0]
    instructions = stack.decode(section["data"][start-section["address"]:stop-section["address"]], start, decoder)
    calls = [item for item in instructions.values() if item.operation == "call"]
    assert [stack.direct_target(item) for item in calls] == [symbols["e820_f0"], symbols["pmm_f0"]]
    assert not any(item.operation in ("push", "pop", "enter", "leave", "ret") for item in instructions.values())
    sp_writes = [item for item in instructions.values()
                 if item.operands.split(",", 1)[0] in stack.SP_NAMES]
    assert len(sp_writes) == 1 and sp_writes[0].operation == "lea"
    assert sp_writes[0].operands.startswith("rsp,[rip+")
    require = max(needs)
    return dict(objects=bindings, physical_stack_bytes=131072, unchanged_policy_limit=65536,
                required_stack_bytes=require, caller_stack_debt=0, direct_calls=len(calls),
                kernel_end=symbols["__kernel_end"], allocator_arena_base=original.BASE)


def link_variant(output, variant, allocator, admission, runner, decoder):
    directory = output / "images" / variant
    directory.mkdir(parents=True)
    invalid = variant == "invalid-state-refused"
    initial, cases, stats = original.make_cases(invalid)
    trace.catalog(invalid)
    initial_path, cases_path = directory / "initial.bin", directory / "cases.bin"
    initial_path.write_bytes(initial); cases_path.write_bytes(cases)
    save(directory / "cases.json", stats)
    renamed, e820, observer = directory / "pmm.o", directory / "e820.o", directory / "observer.o"
    runner.run(["objcopy", "--redefine-sym", "pmm_contiguous=pmm_f0", allocator, renamed])
    runner.run(["objcopy", "--redefine-sym", "f0=e820_f0", admission, e820])
    command = ["cc", "-m64", "-c", "-nostdlib", "-fno-pie",
               f"-DSTATE_BYTES={len(initial)}", f"-DCASE_COUNT={stats['case_count']}",
               f"-DCASE_BYTES={64+len(initial)}", f'-DINITIAL_PATH="{initial_path}"',
               f'-DCASES_PATH="{cases_path}"']
    flags = {"invalid-state-refused": "INVALID_STATE", "physical-corruption-detected": "CORRUPT_PHYSICAL",
             "stale-reply-detected": "STALE_REPLY", "reuse-skipped-fill-detected": "SKIP_REUSE_FILL"}
    if variant in flags:
        command.append("-D" + flags[variant])
    runner.run([*command, FIXTURE, "-o", observer])
    guest, image = directory / "guest.elf", directory / "guest32.elf"
    runner.run(["ld", "-nostdlib", "-z", "noexecstack", "-z", "max-page-size=0x1000",
                "-T", original.LINKER, "-o", guest, observer, renamed, e820])
    assert not runner.run(["nm", "-u", guest]).stdout.strip()
    runner.run(["objcopy", "-O", "elf32-i386", guest, image])
    bindings = image_binding(guest, image, (
        ("allocator", allocator, renamed, "pmm_contiguous", "pmm_f0"),
        ("e820", admission, e820, "f0", "e820_f0")), decoder)
    return dict(variant=variant, image=identity(image), linked=identity(guest),
                initial=identity(initial_path), cases=identity(cases_path), bindings=bindings)


def build(output, core, compiler_directory):
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    assert FIXTURE.read_bytes() == author.generated()
    inputs = {name: identity(path) for name, path in input_paths().items()}
    report = dict(schema=SCHEMA, status="FAIL", output=str(output), source_inputs=inputs,
                  guest_executions=0, default_kernel_installed=False, full_linux_acceptance="HOLD")
    save(output / "report.json", report)
    runner = original.Commands(output)
    try:
        for name, row in inputs.items():
            destination = output / "inputs" / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(Path(row["path"]).read_bytes())
        report["builds"] = {"native": native.build(output / "native-build", SOURCE, SPECS, core, compiler_directory)}
        for name, raw in mutant_sources():
            path = output / (name + ".hepta"); path.write_bytes(raw)
            report["builds"][name] = native.build(output / (name + "-build"), path, SPECS, core, compiler_directory)
        admission = original.compile_twice(core, original.ADMISSION.read_bytes(), "e820-region", output, runner)
        report["admission"] = identity(admission)
        decoder = shutil.which("objdump"); assert decoder
        report["decoder"] = identity(decoder)
        report["images"] = []
        for variant in trace.VARIANTS:
            selected = report["builds"].get(variant, report["builds"]["native"])
            report["images"].append(link_variant(output, variant, Path(selected["object"]["path"]),
                                                   admission, runner, decoder))
        payload = output / "payload"; payload.mkdir()
        manifest = dict(schema="heptakernel.pmm-linux-bitmap-v2-guest-payload.v1", files={}, images=[],
                        machines=[list(x) for x in trace.MACHINES])
        for name in PAYLOAD_SOURCES:
            destination = payload / name; destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes((ROOT / name).read_bytes())
            manifest["files"][name] = {k: identity(destination)[k] for k in ("bytes", "sha256")}
        for row in report["images"]:
            name = "images/" + row["variant"] + "/guest32.elf"
            destination = payload / name; destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(Path(row["image"]["path"]).read_bytes())
            manifest["files"][name] = {k: identity(destination)[k] for k in ("bytes", "sha256")}
            manifest["images"].append(dict(variant=row["variant"], image=name))
        save(payload / "guest-manifest.json", manifest)
        report["payload_manifest"] = identity(payload / "guest-manifest.json")
        archive = output / "payload.tar.gz"
        with tarfile.open(archive, "w:gz") as target:
            for path in sorted(payload.rglob("*")):
                if path.is_file():
                    target.add(path, arcname=str(path.relative_to(payload)), recursive=False)
        report["payload_archive"] = identity(archive)
        report["artifacts"] = {str(p.relative_to(output)): identity(p) for p in sorted(output.rglob("*"))
                               if p.is_file() and p != output / "report.json"}
        report["status"] = "BUILT"
    except BaseException as error:
        report["error"] = repr(error)
        raise
    finally:
        report["retained_commands"] = runner.count
        save(output / "report.json", report)
    return report


def bound_native_build(built, directory, source):
    assert built["output"] == str(directory)
    assert set(built["artifacts"]) == BUILD_ARTIFACTS
    for name in BUILD_ARTIFACTS:
        assert identity(directory / name) == built["artifacts"][name]
    for key, path in (("source", source), ("object", directory / "objects/subject.o"),
                      ("library", directory / "subject.so"),
                      ("helper", ROOT / "tests/pmm_contiguous_linux_bitmap_v2_native_support.py")):
        assert identity(path) == built[key]
    assert trace.canonical(trace.read_json((directory / "report.json").read_bytes())) == trace.canonical(built)
    assert trace.canonical(built["exports"]) == trace.canonical(SPECS)
    for key, expected in (("subject_compiler_invocations", 2), ("gate_compiler_invocations", 1),
                          ("subject_library_loads", 0), ("subject_calls", 0), ("guest_executions", 0)):
        assert type(built[key]) is int and built[key] == expected
    lock = native.prelink.load_lock()
    receipt = dict(source_sha256=lock["source_sha256"], object_sha256=lock["object_sha256"],
                   loaded_complete_text_sha256=lock["text_sha256"], loaded_complete_text_unchanged=True,
                   compiler_sha256=lock["compiler_sha256"], undefined_symbols=[], profile=lock["profile"],
                   lock_sha256=native.sha(native.prelink.LOCK_PATH.read_bytes()), object_capacity=24,
                   abi_record_capacity=1024, output_bytes=256, workspace_bytes=65536,
                   original_16_object_gate_and_locks_unchanged=True)
    assert trace.canonical(built["prelink"]) == trace.canonical(dict(code=0, receipt=receipt, seals=15))
    admission = directory / "admission"
    assert (admission / "gate.hepta").read_bytes() == native.prelink.SOURCE.read_bytes()
    obj = (admission / "gate.o").read_bytes()
    assert native.sha(obj) == lock["object_sha256"]
    assert (admission / "gate.stdout").read_bytes() == obj and (admission / "gate.stderr").read_bytes() == b""
    text = elf(obj)["sections"][".text"]["data"]
    linked = elf((admission / "gate.so").read_bytes())
    assert linked["sections"][".text"]["data"] == text and native.sha(text) == lock["text_sha256"]
    assert not any(row["name"] and row["section"] == 0 for row in linked["records"])
    link = trace.read_json((directory / "link.json").read_bytes())
    assert set(link) == {"argv", "exit_code", "tool"} and type(link["exit_code"]) is int and link["exit_code"] == 0
    argv = link["argv"]
    assert type(argv) is list and len(argv) == 11
    assert argv[1:10] == ["-shared", "--no-undefined", "-Bsymbolic", "--hash-style=gnu",
                         "--build-id=none", "-z", "noexecstack", "-o", str(directory / "subject.so")]
    assert type(argv[10]) is str and argv[10].startswith("/proc/self/fd/")
    assert argv[10].removeprefix("/proc/self/fd/").isdigit()
    assert identity(argv[0]) == link["tool"]
    assert (directory / "link.stdout").read_bytes() == (directory / "link.stderr").read_bytes() == b""
    native.verify_build(built)


def required_artifacts():
    names = {"inputs/" + name for name in SOURCE_INPUTS}
    names.update({"e820-region.hepta", "e820-region-1.o", "e820-region-2.o", "payload.tar.gz"})
    for variant in ("native", *(name for name, _ in mutant_sources())):
        directory = "native-build" if variant == "native" else variant + "-build"
        names.update(directory + "/" + name for name in BUILD_ARTIFACTS | {"report.json"})
        if variant != "native":
            names.add(variant + ".hepta")
    for variant in trace.VARIANTS:
        names.update("images/" + variant + "/" + name for name in
                     ("initial.bin", "cases.bin", "cases.json", "pmm.o", "e820.o", "observer.o", "guest.elf", "guest32.elf"))
        names.add("payload/images/" + variant + "/guest32.elf")
    names.update("payload/" + name for name in (*PAYLOAD_SOURCES, "guest-manifest.json"))
    names.update(f"commands/{index:04d}.{suffix}" for index in range(57)
                 for suffix in ("command.json", "status.json", "stdout", "stderr"))
    return names


def verify_commands(report, output):
    assert type(report["retained_commands"]) is int and report["retained_commands"] == 57
    core = report["builds"]["native"]["core"]["path"]
    admission = output / "e820-region-1.o"
    expected = [[core], [core], ["nm", "-u", str(admission)]]
    assert (output / "e820-region.hepta").read_bytes() == original.ADMISSION.read_bytes()
    assert admission.read_bytes() == (output / "e820-region-2.o").read_bytes()
    assert report["admission"] == identity(admission)
    for variant in trace.VARIANTS:
        directory = output / "images" / variant
        initial, packed, stats = original.make_cases(variant == "invalid-state-refused")
        assert (directory / "initial.bin").read_bytes() == initial
        assert (directory / "cases.bin").read_bytes() == packed
        assert trace.canonical(trace.read_json((directory / "cases.json").read_bytes())) == trace.canonical(stats)
        selected = report["builds"].get(variant, report["builds"]["native"])
        cc = ["cc", "-m64", "-c", "-nostdlib", "-fno-pie", f"-DSTATE_BYTES={len(initial)}",
              f"-DCASE_COUNT={stats['case_count']}", f"-DCASE_BYTES={64+len(initial)}",
              f'-DINITIAL_PATH="{directory / "initial.bin"}"', f'-DCASES_PATH="{directory / "cases.bin"}"']
        flag = {"invalid-state-refused": "INVALID_STATE", "physical-corruption-detected": "CORRUPT_PHYSICAL",
                "stale-reply-detected": "STALE_REPLY", "reuse-skipped-fill-detected": "SKIP_REUSE_FILL"}.get(variant)
        if flag:
            cc.append("-D" + flag)
        cc.extend([str(FIXTURE), "-o", str(directory / "observer.o")])
        expected.extend([
            ["objcopy", "--redefine-sym", "pmm_contiguous=pmm_f0", selected["object"]["path"], str(directory / "pmm.o")],
            ["objcopy", "--redefine-sym", "f0=e820_f0", str(admission), str(directory / "e820.o")], cc,
            ["ld", "-nostdlib", "-z", "noexecstack", "-z", "max-page-size=0x1000", "-T", str(original.LINKER),
             "-o", str(directory / "guest.elf"), str(directory / "observer.o"), str(directory / "pmm.o"), str(directory / "e820.o")],
            ["nm", "-u", str(directory / "guest.elf")],
            ["objcopy", "-O", "elf32-i386", str(directory / "guest.elf"), str(directory / "guest32.elf")]])
    assert len(expected) == 57
    for index, argv in enumerate(expected):
        base = output / "commands" / f"{index:04d}"
        command = dict(argv=argv, timeout=60, status="FAIL")
        assert trace.canonical(trace.read_json(base.with_suffix(".command.json").read_bytes())) == trace.canonical(command)
        status = dict(command, status="PASS", returncode=0,
                      stdout=identity(base.with_suffix(".stdout")), stderr=identity(base.with_suffix(".stderr")))
        assert trace.canonical(trace.read_json(base.with_suffix(".status.json").read_bytes())) == trace.canonical(status)
        assert base.with_suffix(".stderr").read_bytes() == b""
        assert base.with_suffix(".stdout").read_bytes() == (admission.read_bytes() if index < 2 else b"")


def verify_build(report):
    assert set(report) == {"schema", "status", "output", "source_inputs", "guest_executions",
                           "default_kernel_installed", "full_linux_acceptance", "builds", "admission",
                           "decoder", "images", "payload_manifest", "payload_archive", "artifacts", "retained_commands"}
    assert report["schema"] == SCHEMA and report["status"] == "BUILT"
    assert type(report["guest_executions"]) is int and report["guest_executions"] == 0
    assert report["default_kernel_installed"] is False and report["full_linux_acceptance"] == "HOLD"
    output = Path(report["output"])
    sources = input_paths()
    assert set(report["source_inputs"]) == set(sources)
    for name, path in sources.items():
        assert identity(path) == report["source_inputs"][name]
        assert (output / "inputs" / name).read_bytes() == path.read_bytes()
    actual_artifacts = {str(p.relative_to(output)) for p in output.rglob("*")
                        if p.is_file() and p != output / "report.json"}
    assert set(report["artifacts"]) == actual_artifacts == required_artifacts()
    for name, row in report["artifacts"].items():
        assert identity(output / name) == row
    assert FIXTURE.read_bytes() == author.generated()
    assert set(report["builds"]) == {"native", *(name for name, _ in mutant_sources())}
    for name, built in report["builds"].items():
        directory = output / ("native-build" if name == "native" else name + "-build")
        source = SOURCE if name == "native" else output / (name + ".hepta")
        bound_native_build(built, directory, source)
    verify_commands(report, output)
    assert Path(report["builds"]["native"]["source"]["path"]).read_bytes() == SOURCE.read_bytes()
    for name, raw in mutant_sources():
        assert Path(report["builds"][name]["source"]["path"]).read_bytes() == raw
    assert [row["variant"] for row in report["images"]] == list(trace.VARIANTS)
    for row in report["images"]:
        directory = output / "images" / row["variant"]
        for key, name in (("image", "guest32.elf"), ("linked", "guest.elf"),
                          ("initial", "initial.bin"), ("cases", "cases.bin")):
            assert row[key] == identity(directory / name)
        role = row["variant"] if row["variant"] in report["builds"] else "native"
        expected_allocator = report["builds"][role]["object"]
        assert row["bindings"]["objects"]["allocator"]["object"] == expected_allocator
        assert row["bindings"]["objects"]["e820"]["object"] == report["admission"]
        objects = []
        for name in ("allocator", "e820"):
            item = row["bindings"]["objects"][name]
            objects.append((name, item["object"]["path"], item["renamed_object"]["path"],
                            item["original_entry"], item["linked_entry"]))
        assert image_binding(row["linked"]["path"], row["image"]["path"], objects,
                             report["decoder"]["path"]) == row["bindings"]
    assert identity(report["decoder"]["path"]) == report["decoder"]
    payload = output / "payload"
    assert report["payload_manifest"] == identity(payload / "guest-manifest.json")
    assert report["payload_archive"] == identity(output / "payload.tar.gz")
    expected_manifest = dict(schema="heptakernel.pmm-linux-bitmap-v2-guest-payload.v1", files={}, images=[],
                             machines=[list(x) for x in trace.MACHINES])
    for name in PAYLOAD_SOURCES:
        assert (payload / name).read_bytes() == (ROOT / name).read_bytes()
        expected_manifest["files"][name] = {k: identity(payload / name)[k] for k in ("bytes", "sha256")}
    for row in report["images"]:
        name = "images/" + row["variant"] + "/guest32.elf"
        assert (payload / name).read_bytes() == Path(row["image"]["path"]).read_bytes()
        expected_manifest["files"][name] = {k: row["image"][k] for k in ("bytes", "sha256")}
        expected_manifest["images"].append(dict(variant=row["variant"], image=name))
    assert trace.canonical(trace.read_json((payload / "guest-manifest.json").read_bytes())) == trace.canonical(expected_manifest)
    with tarfile.open(output / "payload.tar.gz", "r:gz") as archive:
        expected_members = set(expected_manifest["files"]) | {"guest-manifest.json"}
        members = archive.getmembers()
        assert len(members) == len(expected_members) and {member.name for member in members} == expected_members
        for member in members:
            assert member.isfile() and archive.extractfile(member).read() == (payload / member.name).read_bytes()
    return output


def verify_execution(build_report, execution_directory, execution=None):
    execution_directory = Path(execution_directory).resolve()
    if execution is None:
        execution = trace.read_json((execution_directory / "report.json").read_bytes())
    assert set(execution) == {"schema", "status", "output", "manifest", "launcher", "qemu", "qemu_version",
                              "guest_boots", "runs", "default_kernel_installed", "full_linux_acceptance",
                              "positive_allocator_calls", "positive_page_writes", "positive_page_verifications",
                              "positive_reused_pages", "negative_control_boots"}
    assert execution["schema"] == "heptakernel.pmm-linux-bitmap-v2-qemu-execution.v1"
    assert execution["status"] == "PASS" and type(execution["guest_boots"]) is int and execution["guest_boots"] == 18
    assert execution["default_kernel_installed"] is False and execution["full_linux_acceptance"] == "HOLD"
    assert {k: execution["manifest"][k] for k in ("bytes", "sha256")} == {
        k: build_report["payload_manifest"][k] for k in ("bytes", "sha256")}
    assert {k: execution["launcher"][k] for k in ("bytes", "sha256")} == {
        k: identity(ROOT / PAYLOAD_SOURCES[0])[k] for k in ("bytes", "sha256")}
    assert set(execution["qemu"]) == {"path", "bytes", "sha256"}
    assert Path(execution["qemu"]["path"]).is_absolute()
    assert type(execution["qemu"]["bytes"]) is int and execution["qemu"]["bytes"] > 0
    assert type(execution["qemu"]["sha256"]) is str and len(execution["qemu"]["sha256"]) == 64
    assert all(c in "0123456789abcdef" for c in execution["qemu"]["sha256"])
    remote_bundle = Path(execution["manifest"]["path"]).parent
    remote_output = Path(execution["output"])
    assert remote_bundle.is_absolute() and remote_output.is_absolute()
    assert execution["launcher"]["path"] == str(remote_bundle / PAYLOAD_SOURCES[0])
    assert (execution_directory / "qemu-version.stdout").read_bytes() == execution["qemu_version"].encode()
    assert (execution_directory / "qemu-version.stderr").read_bytes() == b""
    expected_order = [(v, machine, memory) for v in trace.VARIANTS for machine, memory in trace.MACHINES]
    assert [(r["variant"], r["machine"], r["memory"]) for r in execution["runs"]] == expected_order
    summary = dict(status="PASS", guest_boots=18, positive_allocator_calls=0,
                   positive_page_writes=0, positive_page_verifications=0, positive_reused_pages=0,
                   negative_control_boots=0, new_guest_boots=0, new_subject_calls=0, new_subject_compiles=0)
    images = {row["variant"]: row["image"] for row in build_report["images"]}
    expected_files = {"report.json", "qemu-version.stdout", "qemu-version.stderr"}
    for row in execution["runs"]:
        assert set(row) == {"variant", "machine", "memory", "command", "image", "qemu", "expected_exit", "status",
                            "returncode", "stdout", "stderr", "observation"}
        assert row["status"] == "PASS"
        label = row["variant"] + "-" + row["machine"]
        expected_image = str(remote_bundle / "images" / row["variant"] / "guest32.elf")
        assert row["image"]["path"] == expected_image
        expected_command = [execution["qemu"]["path"], "-machine", row["machine"], "-cpu", "qemu64", "-smp", "1",
                            "-m", row["memory"], "-accel", "tcg", "-display", "none", "-serial", "none",
                            "-monitor", "none", "-no-reboot", "-device", "isa-debug-exit,iobase=0xf4,iosize=0x04",
                            "-debugcon", "stdio", "-global", "isa-debugcon.iobase=0xe9", "-kernel", expected_image]
        assert row["command"] == expected_command
        assert trace.canonical(row["qemu"]) == trace.canonical(execution["qemu"])
        command_path = execution_directory / (label + ".command.json")
        expected_files.add(command_path.name)
        command_record = trace.read_json(command_path.read_bytes())
        wanted_command = {key: row[key] for key in ("variant", "machine", "memory", "command", "image", "qemu", "expected_exit")}
        wanted_command["status"] = "FAIL"
        assert trace.canonical(command_record) == trace.canonical(wanted_command)
        assert {k: row["image"][k] for k in ("bytes", "sha256")} == {
            k: images[row["variant"]][k] for k in ("bytes", "sha256")}
        positive = row["variant"] in ("native", "invalid-state-refused")
        assert row["returncode"] == row["expected_exit"] == (33 if positive else 35)
        for stream in ("stdout", "stderr"):
            local = execution_directory / (row["variant"] + "-" + row["machine"] + "." + stream)
            expected_files.add(local.name)
            assert row[stream]["path"] == str(remote_output / local.name)
            actual = identity(local)
            assert {k: actual[k] for k in ("bytes", "sha256")} == {k: row[stream][k] for k in ("bytes", "sha256")}
        assert (execution_directory / (row["variant"] + "-" + row["machine"] + ".stderr")).read_bytes() == b""
        raw = (execution_directory / (row["variant"] + "-" + row["machine"] + ".stdout")).read_bytes()
        observed = trace.verify(raw, row["variant"])
        assert trace.canonical(observed) == trace.canonical(row["observation"])
        if positive:
            for key, item in (("positive_allocator_calls", "actual_allocator_calls"),
                              ("positive_page_writes", "written_pages"),
                              ("positive_page_verifications", "verified_pages"),
                              ("positive_reused_pages", "reused_pages")):
                summary[key] += observed[item]
        else:
            summary["negative_control_boots"] += 1
    for key in ("positive_allocator_calls", "positive_page_writes", "positive_page_verifications",
                "positive_reused_pages", "negative_control_boots"):
        assert type(execution[key]) is int and summary[key] == execution[key]
    assert {str(path.relative_to(execution_directory)) for path in execution_directory.rglob("*")
            if path.is_file()} == expected_files
    return summary


def replay(build_report, execution_directory):
    verify_build(build_report)
    return verify_execution(build_report, execution_directory)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core-compiler", type=Path)
    parser.add_argument("--compiler-directory", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--verify-saved", nargs=2, type=Path, metavar=("BUILD", "EXECUTION"))
    args = parser.parse_args()
    if args.verify_saved:
        report = trace.read_json((args.verify_saved[0] / "report.json").read_bytes())
        print(json.dumps(replay(report, args.verify_saved[1]), sort_keys=True))
    else:
        assert args.output and args.core_compiler and args.compiler_directory
        result = build(args.output, args.core_compiler.resolve(), args.compiler_directory.resolve())
        print(json.dumps(dict(status=result["status"], images=len(result["images"]),
                              archive=result["payload_archive"], guest_boots=0), sort_keys=True))


if __name__ == "__main__":
    main()
