#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pinned two-object native admission for the multi-arena bitmap adapter."""
from __future__ import annotations
import ctypes
from pathlib import Path
import platform
import re
import shutil
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import pmm_multi_arena_linux_bitmap_adapter_v1_cases as cases
import pmm_contiguous_linux_bitmap_v2_native_support as common
import author_pmm_multi_arena_linux_bitmap_adapter_v1 as author

require, sha, canonical, read_json = cases.require, cases.sha, cases.canonical, cases.read_json
EXPORT = "native_disk_init_pmm_pages_linux_bitmap_v2"
LEAF_EXPORT = "pmm_contiguous"
EXPORTS = (EXPORT, LEAF_EXPORT)
SOURCE = ROOT / "src/pmm_multi_arena_linux_bitmap_adapter_v1.hepta"
LEAF = ROOT / "src/pmm_contiguous_linux_bitmap_v2.hepta"
SCHEMA = "heptakernel.pmm-multi-arena-linux-bitmap-adapter-native-build.v1"
SUBJECT_SHA256 = "5f7b3501c1e2c5f77abdcd0d7cf38c44d4e6518cdf42bcafa7b32f3f69969893"
LEAF_SHA256 = "a7449e65a13ae432997523863804a63f5d0e461ecd362a594eae4ca71eddf32c"
FIXED_INPUTS = (
    "tools/author_pmm_multi_arena_linux_bitmap_adapter_v1.py",
    "src/pmm_multi_arena_linux_bitmap_adapter_v1.hepta",
    "compatibility/pmm-multi-arena-linux-bitmap-adapter-v1-abi.json",
    "src/pmm_contiguous_linux_bitmap_v2.hepta", "src/pmm_multi_arena.hepta",
    "tests/test_pmm_multi_arena.py",
    "tests/pmm_multi_arena_linux_bitmap_adapter_v1_cases.py",
    "tests/pmm_multi_arena_linux_bitmap_adapter_v1_native_support.py",
    "tests/test_pmm_multi_arena_linux_bitmap_adapter_v1_native.py",
    "tests/test_pmm_multi_arena_linux_bitmap_adapter_v1_replay.py",
    "tools/bootstrap_hia_kernel.py", "tools/bootstrap_hia_link_disjoint.py",
    "tools/bootstrap_hia_link_scalar.py", "tools/bootstrap_hia_link_views.py",
    "tools/build_hia_vfs_linked_io.py", "tools/check_stack_unsigned_core_arithmetic.py",
    "tests/hia_link_scalar_support.py", "tests/hia_link_views_support.py",
    "tools/hia_object_snapshot.py", "tools/hia_ordinary_elf.py",
    "tools/hia_view_prelink24.py", "tests/pmm_contiguous_linux_bitmap_v2_native_support.py",
    "tests/test_hia_link_scalar.py", "tests/vfs_exec_io_syscall_support.py",
    "tests/vfs_exec_pio_syscall_support.py", "tests/vfs_io_syscall_support.py",
    "tests/vfs_lifecycle_syscall_support.py", "tests/vfs_scalar_syscall_support.py",
    "tests/virtio_blk_legacy_support.py", "compatibility/disk-init-boot-stack-abi.json",
    "compatibility/hia-view-prelink24-lock.json", "src/hia_view_prelink24.hepta")
BUILD_KEYS = {"schema", "status", "output", "source_inputs", "tools", "compiler_qualification",
              "artifacts", "objects", "library", "bindings", "stack", "prelink",
              "subject_compiler_invocations", "gate_compiler_invocations", "native_link_invocations",
              "subject_calls", "subject_library_loads", "guest_executions", "default_runtime_changed",
              "full_linux_acceptance", "complete_text_bytes", "abi_metadata_bytes"}


def same(actual, expected, message):
    require(canonical(actual) == canonical(expected), message)


def save(path, value):
    Path(path).write_bytes(canonical(value))


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))


def source_paths():
    names = set(FIXED_INPUTS)
    names.update(str(p.relative_to(ROOT)) for p in common.disjoint.input_paths())
    names.update(common.prelink.load_lock()["preserved_inputs"])
    return tuple(sorted(names))


def source_inputs():
    return {name: identity(ROOT / name) for name in source_paths()}


def mandatory_artifacts():
    names = {"objects/adapter.hepta", "objects/adapter.o", "objects/leaf.hepta", "objects/leaf.o",
             "adapter.so", "commands.json", "admission/gate.hepta", "admission/gate.stdout",
             "admission/gate.stderr", "admission/gate.o", "admission/gate.so",
             "admission/gate-link.stdout", "admission/gate-link.stderr", "admission/bundle.bin",
             "admission/gate-output.bin", "admission/gate-workspace.bin", "admission/receipt.json",
             "link.stdout", "link.stderr", "link.json"}
    for subject in ("adapter", "leaf"):
        for index in range(2):
            names.update(f"objects/{subject}.compile-{index}.{stream}" for stream in ("stdout", "stderr"))
    names.update("inputs/" + name for name in source_paths())
    return names


def artifact_manifest(output):
    output = Path(output).resolve()
    names = mandatory_artifacts()
    observed = {str(p.relative_to(output)) for p in output.rglob("*")
                if p.is_file() and p != output / "report.json"}
    require(observed == names, "Build artifact set differs: " + repr(sorted(observed ^ names)))
    return {name: identity(output / name) for name in sorted(names)}


def command(output, commands, label, argv, inputs, stdout, stderr, *, data=None, env=None, pass_fds=()):
    result = subprocess.run(argv, input=data, env=env, pass_fds=pass_fds,
                            capture_output=True, timeout=120)
    (output / stdout).write_bytes(result.stdout)
    (output / stderr).write_bytes(result.stderr)
    row = dict(label=label, argv=argv, inputs=inputs, environment=env, exit_code=result.returncode,
               stdout=identity(output / stdout), stderr=identity(output / stderr))
    commands.append(row)
    save(output / "commands.json", commands)
    require(result.returncode == 0 and not result.stderr, "Native command refused: " + label)
    return result.stdout


def inspect_object(path, adapter):
    raw = Path(path).read_bytes()
    require(struct.unpack_from("<HHI", raw, 16) == (1, 62, 1), "Object is not x86-64 ET_REL")
    parsed = common.elf(raw)
    text = parsed["sections"][".text"]
    require((text["type"], text["flags"], text["alignment"]) == (1, 6, 16) and text["size"] > 0,
            "Object text shape differs")
    exported = EXPORT if adapter else LEAF_EXPORT
    public = {name for name, value in parsed["symbols"].items()
              if value["info"] == 18 and value["section"] == text["index"]}
    imported = {value["name"] for value in parsed["records"] if value["name"] and value["section"] == 0}
    require(public == {exported} and imported == ({LEAF_EXPORT} if adapter else set()),
            "Object export/import closure differs")
    records = common.abi_records(Path(path))
    shape = dict(parameters=[6, 7, 7], result=3, effects=14, register_words=6, contract=1)
    expected = [dict(kind=2, name=exported, symbol=2, calls=0, **shape)]
    if adapter:
        expected.append(dict(kind=1, name=LEAF_EXPORT, symbol=3, calls=1, **shape))
    same(records, expected, "Object typed ABI differs")
    relocs = [section for section in parsed["sections"].values()
              if section["type"] in (4, 9) and section["size"]]
    if adapter:
        require(len(relocs) == 1 and relocs[0]["name"] == ".rela.text" and relocs[0]["size"] == 24,
                "Adapter must have exactly one external call relocation")
        offset, info, addend = struct.unpack("<QQq", relocs[0]["data"])
        require(info == (3 << 32) | 4 and addend == -4 and 0 < offset <= text["size"] - 4,
                "Adapter relocation kind or target differs")
        require(text["data"][offset - 1:offset + 4] == b"\xe8\0\0\0\0", "Not a direct call site")
    else:
        require(not relocs, "Original bitmap leaf must remain closed")
    return parsed


def bindings(output, linked):
    text = linked["sections"][".text"]
    rows, end, metadata = [], 0, b""
    for index, (name, exported) in enumerate((("adapter", EXPORT), ("leaf", LEAF_EXPORT))):
        path = output / f"objects/{name}.o"
        original = inspect_object(path, index == 0)
        source = original["sections"][".text"]["data"]
        base = linked["symbols"][exported]["value"] - original["symbols"][exported]["value"]
        start = base - text["address"]
        require(start == ((end + 15) // 16) * 16, "Linked object order or alignment differs")
        padding = text["data"][end:start]
        require(padding in (b"", bytes.fromhex("662e0f1f84000000000090")), "Unexpected executable padding")
        expected, relocations = bytearray(source), []
        relocation = original["sections"].get(".rela.text", {}).get("data", b"")
        for offset, info, addend in struct.iter_unpack("<QQq", relocation):
            target_name = original["records"][info >> 32]["name"]
            target = linked["symbols"][target_name]["value"]
            displacement = target + addend - base - offset
            require(-(1 << 31) <= displacement < 1 << 31, "Call target out of signed rel32 range")
            struct.pack_into("<i", expected, offset, displacement)
            relocations.append(dict(offset=offset, symbol=target_name, target=target, displacement=displacement))
        require(text["data"][start:start + len(expected)] == bytes(expected), "Complete object text changed")
        rows.append(dict(name=name, source_text_sha256=sha(source), linked_text_sha256=sha(bytes(expected)),
                         text_bytes=len(source), base=base, padding_before_hex=padding.hex(), relocations=relocations))
        end = start + len(expected)
        metadata += original["sections"][".hia.abi"]["data"]
    require(end == text["size"], "Unbound trailing executable text")
    require(linked["sections"][".hia.abi"]["data"] == metadata, "Linked ABI metadata changed")
    return rows


def verify_commands(output, report):
    commands = read_json((output / "commands.json").read_bytes())
    require(isinstance(commands, list) and len(commands) == 7, "Native command count differs")
    tools = report["tools"]
    expected = []
    for name in ("adapter", "leaf"):
        for index in range(2):
            expected.append(dict(label=f"compile-{name}-{index}", argv=[tools["compiler"]["path"]],
                inputs=[identity(output / f"objects/{name}.hepta")], environment={"PATH": ""}, exit_code=0,
                stdout=identity(output / f"objects/{name}.compile-{index}.stdout"),
                stderr=identity(output / f"objects/{name}.compile-{index}.stderr")))
    expected.append(dict(label="compile-gate", argv=[tools["core"]["path"]],
        inputs=[identity(output / "admission/gate.hepta")], environment={"PATH": ""}, exit_code=0,
        stdout=identity(output / "admission/gate.stdout"), stderr=identity(output / "admission/gate.stderr")))
    link_flags = ["-shared", "--no-undefined", "-Bsymbolic", "--hash-style=gnu", "--build-id=none", "-z", "noexecstack"]
    expected.append(dict(label="link-gate", argv=[tools["ld"]["path"], *link_flags,
        "-o", str(output / "admission/gate.so"), str(output / "admission/gate.o")],
        inputs=[identity(output / "admission/gate.o")], environment=None, exit_code=0,
        stdout=identity(output / "admission/gate-link.stdout"), stderr=identity(output / "admission/gate-link.stderr")))
    saved = read_json((output / "link.json").read_bytes())
    require(set(saved) == {"snapshot_paths", "seals", "objects"}, "Snapshot metadata fields differ")
    paths = saved["snapshot_paths"]
    require(isinstance(paths, list) and len(paths) == 2 and len(set(paths)) == 2 and
            all(type(p) is str and re.fullmatch(r"/proc/self/fd/[0-9]+", p) for p in paths),
            "Native linker must consume two sealed object descriptors")
    same(saved["seals"], 15, "Native object snapshots were not fully sealed")
    objects = [identity(output / f"objects/{name}.o") for name in ("adapter", "leaf")]
    same(saved["objects"], objects, "Link snapshot object identities differ")
    expected.append(dict(label="link-subject", argv=[tools["ld"]["path"], *link_flags,
        "-o", str(output / "adapter.so"), *paths], inputs=objects, environment=None, exit_code=0,
        stdout=identity(output / "link.stdout"), stderr=identity(output / "link.stderr")))
    same(commands, expected, "Saved native commands differ from required build procedure")


def verify_build(report):
    require(type(report) is dict and set(report) == BUILD_KEYS, "Build report fields differ")
    require(report["schema"] == SCHEMA and report["status"] == "COMPILED", "Build incomplete")
    output = Path(report["output"])
    require(output.is_absolute() and str(output.resolve()) == str(output), "Noncanonical build path")
    author.check()
    require(sha(SOURCE.read_bytes()) == SUBJECT_SHA256 and sha(LEAF.read_bytes()) == LEAF_SHA256,
            "Frozen subject source changed")
    same(report["source_inputs"], source_inputs(), "Build source obligations changed")
    for name in source_paths():
        require((output / "inputs" / name).read_bytes() == (ROOT / name).read_bytes(), "Frozen input differs: " + name)
    same(report["artifacts"], artifact_manifest(output), "Native artifact manifest differs")
    require(set(report["tools"]) == {"core", "compiler", "ld", "decoder", "python"}, "Required tool identity missing")
    for name, row in report["tools"].items():
        same(row, identity(row["path"]), "Tool identity changed: " + name)
    for name, executable in (("ld", shutil.which("ld")), ("decoder", shutil.which("objdump")),
                             ("python", sys.executable)):
        require(executable is not None, "Required local tool is unavailable: " + name)
        same(report["tools"][name], identity(executable), "Reported tool is not the required local tool: " + name)
    core_lock = read_json((ROOT / "compatibility/hia-toolchain-lock.json").read_bytes())
    require(report["tools"]["core"]["sha256"] == core_lock["compiler_sha256"], "Core compiler not pinned")
    compiler = Path(report["tools"]["compiler"]["path"])
    require(compiler.name == "compiler-rebuilt-2", "Wrong native compiler stage")
    same(report["compiler_qualification"], common.disjoint.validate_compiler(compiler.parent),
         "Compiler qualification changed")
    for name, source in (("adapter", SOURCE), ("leaf", LEAF)):
        raw = (output / f"objects/{name}.o").read_bytes()
        require((output / f"objects/{name}.hepta").read_bytes() == source.read_bytes(), "Wrong compiler stdin")
        for index in range(2):
            require((output / f"objects/{name}.compile-{index}.stdout").read_bytes() == raw,
                    "Subject repeated compiles differ")
            require(not (output / f"objects/{name}.compile-{index}.stderr").read_bytes(), "Compiler diagnostics")
    same(report["objects"], {name: identity(output / f"objects/{name}.o") for name in ("adapter", "leaf")},
         "Wrong subject object paths")
    same(report["library"], identity(output / "adapter.so"), "Wrong native library path")
    linked_raw = (output / "adapter.so").read_bytes()
    linked = common.elf(linked_raw)
    common.hia_ordinary_elf.validate(linked_raw, linked, EXPORTS)
    same(report["bindings"], bindings(output, linked), "Complete original object binding differs")
    same(report["stack"], common.reconstruct_stack(linked, EXPORTS, report["tools"]["decoder"]["path"]),
         "Stack does not reconstruct from full native text")
    lock = common.prelink.load_lock()
    gate_raw = (output / "admission/gate.o").read_bytes()
    require(sha(gate_raw) == lock["object_sha256"], "Gate object not locked")
    require((output / "admission/gate.hepta").read_bytes() == common.prelink.SOURCE.read_bytes(), "Gate source differs")
    require((output / "admission/gate.stdout").read_bytes() == gate_raw and
            not (output / "admission/gate.stderr").read_bytes(), "Gate compiler output differs")
    gate_so = (output / "admission/gate.so").read_bytes()
    gate_elf = common.elf(gate_so)
    common.hia_ordinary_elf.validate(gate_so, gate_elf, ["f0"])
    gate_text = common.elf(gate_raw)["sections"][".text"]["data"]
    require(gate_elf["sections"][".text"]["data"] == gate_text and sha(gate_text) == lock["text_sha256"],
            "Complete locked gate text changed")
    payload = common.bundle([(output / f"objects/{name}.o").read_bytes() for name in ("adapter", "leaf")])
    require((output / "admission/bundle.bin").read_bytes() == payload, "Admission bundle differs")
    require((output / "admission/gate-output.bin").read_bytes() ==
            b"HIALVO01" + struct.pack("<4Q", 2, 3, 1, 1) + bytes(216), "Prelink did not admit exact closure")
    workspace = (output / "admission/gate-workspace.bin").read_bytes()
    require(len(workspace) == 65536, "Prelink workspace missing")
    receipt = dict(native_gate_calls=1, code=0, admitted_objects=2, abi_records=3, import_edges=1,
                   external_call_sites=1, loaded_complete_text_sha256=sha(gate_text),
                   loaded_complete_text_unchanged=True, bundle_sha256=sha(payload), workspace_sha256=sha(workspace))
    same(report["prelink"], receipt, "Native prelink evidence differs")
    same(read_json((output / "admission/receipt.json").read_bytes()), receipt, "Prelink receipt differs")
    verify_commands(output, report)
    for name in ("admission/gate-link.stdout", "admission/gate-link.stderr", "link.stdout", "link.stderr"):
        require(not (output / name).read_bytes(), "Unexpected linker diagnostics")
    fixed = dict(subject_compiler_invocations=4, gate_compiler_invocations=1, native_link_invocations=2,
                 subject_calls=0, subject_library_loads=0, guest_executions=0, default_runtime_changed=False,
                 full_linux_acceptance="HOLD", complete_text_bytes=linked["sections"][".text"]["size"],
                 abi_metadata_bytes=linked["sections"][".hia.abi"]["size"])
    same({key: report[key] for key in fixed}, fixed, "Build counters or scope differ")
    return linked


def build(output, core_compiler, compiler_directory):
    require(not sys.flags.optimize and sys.platform == "linux" and platform.machine().lower() in ("x86_64", "amd64"),
            "Requires Linux x86-64 with assertions")
    author.check()
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    (output / "objects").mkdir(); (output / "admission").mkdir()
    report = dict(schema=SCHEMA, status="FAIL", output=str(output))
    commands = []
    try:
        inputs = source_inputs()
        for name in inputs:
            path = output / "inputs" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes((ROOT / name).read_bytes())
        core = Path(core_compiler).resolve()
        compiler = Path(compiler_directory).resolve() / "compiler-rebuilt-2"
        ld = Path(shutil.which("ld") or "").resolve()
        decoder = Path(shutil.which("objdump") or "").resolve()
        tools = {name: identity(path) for name, path in (("core", core), ("compiler", compiler),
                 ("ld", ld), ("decoder", decoder), ("python", Path(sys.executable).resolve()))}
        qualification = common.disjoint.validate_compiler(compiler.parent)
        lock = common.prelink.load_lock()
        require(tools["core"]["sha256"] == lock["compiler_sha256"], "Unpinned core compiler")
        for name, source in (("adapter", SOURCE), ("leaf", LEAF)):
            copied = output / f"objects/{name}.hepta"
            copied.write_bytes(source.read_bytes())
            runs = []
            for index in range(2):
                runs.append(command(output, commands, f"compile-{name}-{index}", [str(compiler)],
                    [identity(copied)], f"objects/{name}.compile-{index}.stdout",
                    f"objects/{name}.compile-{index}.stderr", data=copied.read_bytes(), env={"PATH": ""}))
            require(runs[0] == runs[1] and runs[0][:4] == b"\x7fELF", "Double native compilation differs")
            (output / f"objects/{name}.o").write_bytes(runs[0])
            inspect_object(output / f"objects/{name}.o", name == "adapter")
        gate_source = output / "admission/gate.hepta"
        gate_source.write_bytes(common.prelink.SOURCE.read_bytes())
        gate_raw = command(output, commands, "compile-gate", [str(core)], [identity(gate_source)],
            "admission/gate.stdout", "admission/gate.stderr", data=gate_source.read_bytes(), env={"PATH": ""})
        require(sha(gate_raw) == lock["object_sha256"], "Gate compilation not pinned")
        gate_object, gate_path = output / "admission/gate.o", output / "admission/gate.so"
        gate_object.write_bytes(gate_raw)
        link_flags = ["-shared", "--no-undefined", "-Bsymbolic", "--hash-style=gnu", "--build-id=none", "-z", "noexecstack"]
        command(output, commands, "link-gate", [str(ld), *link_flags, "-o", str(gate_path), str(gate_object)],
                [identity(gate_object)], "admission/gate-link.stdout", "admission/gate-link.stderr")
        gate_library = ctypes.CDLL(str(gate_path))
        gate = gate_library.f0
        gate.argtypes = [ctypes.c_void_p, ctypes.c_size_t] * 3
        gate.restype = ctypes.c_uint32
        gate_text = common.elf(gate_raw)["sections"][".text"]["data"]
        gate_address = ctypes.cast(gate, ctypes.c_void_p).value
        require(ctypes.string_at(gate_address, len(gate_text)) == gate_text, "Loaded gate differs")
        objects = [output / f"objects/{name}.o" for name in ("adapter", "leaf")]
        with common.sealed_objects(objects, [sha(path.read_bytes()) for path in objects]) as snapshot:
            payload = common.bundle(snapshot["payloads"])
            code, answer, workspace = common.gate_call(gate, payload)
            (output / "admission/bundle.bin").write_bytes(payload)
            (output / "admission/gate-output.bin").write_bytes(answer)
            (output / "admission/gate-workspace.bin").write_bytes(workspace)
            require(code == 0 and ctypes.string_at(gate_address, len(gate_text)) == gate_text,
                    "Native closure gate failed or changed")
            receipt = dict(native_gate_calls=1, code=code, admitted_objects=2, abi_records=3, import_edges=1,
                external_call_sites=1, loaded_complete_text_sha256=sha(gate_text), loaded_complete_text_unchanged=True,
                bundle_sha256=sha(payload), workspace_sha256=sha(workspace))
            save(output / "admission/receipt.json", receipt)
            save(output / "link.json", dict(snapshot_paths=[str(p) for p in snapshot["paths"]],
                seals=snapshot["seals"], objects=[identity(p) for p in objects]))
            command(output, commands, "link-subject", [str(ld), *link_flags, "-o", str(output / "adapter.so"),
                *[str(p) for p in snapshot["paths"]]], [identity(p) for p in objects], "link.stdout", "link.stderr",
                pass_fds=snapshot["descriptors"])
            common.verify_originals(objects, snapshot["payloads"])
        linked = common.elf((output / "adapter.so").read_bytes())
        report.update(status="COMPILED", source_inputs=inputs, tools=tools, compiler_qualification=qualification,
            artifacts=artifact_manifest(output), objects={name: identity(output / f"objects/{name}.o") for name in ("adapter", "leaf")},
            library=identity(output / "adapter.so"), bindings=bindings(output, linked),
            stack=common.reconstruct_stack(linked, EXPORTS, str(decoder)), prelink=receipt,
            subject_compiler_invocations=4, gate_compiler_invocations=1, native_link_invocations=2,
            subject_calls=0, subject_library_loads=0, guest_executions=0, default_runtime_changed=False,
            full_linux_acceptance="HOLD", complete_text_bytes=linked["sections"][".text"]["size"],
            abi_metadata_bytes=linked["sections"][".hia.abi"]["size"])
        verify_build(report)
    except BaseException as error:
        report.update(status="FAIL", error=repr(error))
        raise
    finally:
        save(output / "report.json", report)
    return report


class Loaded:
    def __init__(self, report):
        self.parsed = verify_build(report)
        self.library = ctypes.CDLL(report["library"]["path"])
        self.function = getattr(self.library, EXPORT)
        self.function.argtypes = [ctypes.c_void_p, ctypes.c_size_t] * 3
        self.function.restype = ctypes.c_uint32
        self.text = self.parsed["sections"][".text"]["data"]
        self.address = ctypes.cast(self.function, ctypes.c_void_p).value - self.parsed["symbols"][EXPORT]["value"]
        self.address += self.parsed["sections"][".text"]["address"]
        self.check()

    def check(self):
        require(ctypes.string_at(self.address, len(self.text)) == self.text, "Loaded complete subject text changed")
        return sha(self.text)
