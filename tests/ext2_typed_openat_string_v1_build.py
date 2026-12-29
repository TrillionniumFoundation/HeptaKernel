#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build the real three-object openat/string graph and its frozen v2 control."""
from __future__ import annotations
import ctypes as C
from pathlib import Path
import shutil
import struct
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit("Native binding requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import author_ext2_typed_openat_string_v1 as author
import run_ext2_typed_openat_v2_native as retained
import bootstrap_hia_link_disjoint as disjoint
import bootstrap_hia_link_views as views
import check_disk_init_boot_stack as stack
import hia_object_snapshot as snapshots
import hia_ordinary_elf as ordinary
import hia_view_prelink24 as prelink
from hia_link_scalar_support import elf, gate_call
from hia_link_views_support import abi_records, bundle, parameter_ffi
sha, identity, write_json, command = retained.sha, retained.identity, retained.write_json, retained.command
LINEAR = author.base.IMPORT
STRING_EXPORTS = ("native_linux_memchr_v1", "native_linux_strlen_v1", "native_linux_strnchr_v1",
                  "native_linux_strspn_v1", "native_linux_strcspn_v1", "native_linux_strpbrk_v1")
SCHEMA = "heptakernel.ext2-typed-openat-string-v1-build.v1"

def record(name, kind, parameters, effects, calls=0):
    return [name, kind, parameters, 1, effects,
            sum(2 if item in (6, 7) else 1 for item in parameters), calls, 1]

EXPECTED = {
    "linear": [record(LINEAR, 2, [6, 6, 7], 14)],
    "string": [record(name, 2, [6] if index == 1 else [6, 1, 1] if index in (0, 2) else [6, 6], 10)
               for index, name in enumerate(STRING_EXPORTS)],
    "caller": [record(author.EXPORT, 2, [6, 7, 6], 14), record(LINEAR, 1, [6, 6, 7], 14, 1),
               record(author.IMPORT, 1, [6, 1, 1], 10, 1)],
    "original": [record(author.previous.EXPORT, 2, [6, 7, 6], 14),
                 record(LINEAR, 1, [6, 6, 7], 14, 1)],
}

def inspect(path, role):
    raw = Path(path).read_bytes()
    parsed, records = elf(raw), abi_records(Path(path))
    assert struct.unpack_from("<HHI", raw, 16) == (1, 62, 1)
    fields = ("name", "kind", "parameters", "result", "effects", "register_words", "calls", "contract")
    assert [[row[key] for key in fields] for row in records] == EXPECTED[role]
    text, meta = parsed["sections"][".text"], parsed["sections"][".hia.abi"]
    exports = {name for name, symbol in parsed["symbols"].items()
               if symbol["info"] == 18 and symbol["section"] == text["index"]}
    imports = {name for name, symbol in parsed["symbols"].items() if name and symbol["section"] == 0}
    assert exports == {row[0] for row in EXPECTED[role] if row[1] == 2}
    assert imports == {row[0] for row in EXPECTED[role] if row[1] == 1}
    assert (meta["type"], meta["flags"], meta["alignment"], meta["size"]) == (
        1, 0, 8, 32 + 320 * len(records))
    assert {name for name in parsed["sections"] if name.startswith(".hia.")} == {".hia.abi"}
    relocations = parsed["sections"].get(".rela.text", dict(size=0, data=b""))
    assert relocations["size"] == 24 * sum(row[6] for row in EXPECTED[role] if row[1] == 1)
    assert all(not row["size"] or name == ".rela.text" for name, row in parsed["sections"].items()
               if row["type"] in (4, 9))
    return parsed, records

def compile_pair(report, output, role, compiler, source):
    source_file = output / (role + ".hepta")
    source_file.write_bytes(source)
    binaries = [command(report, output, role + ".compile-" + str(index), [compiler],
                        source=source, environment={"PATH": ""}) for index in range(2)]
    assert binaries[0] == binaries[1]
    path = output / (role + ".o")
    path.write_bytes(binaries[0])
    parsed, records = inspect(path, role)
    text = parsed["sections"][".text"]
    return dict(role=role, **identity(path), source_sha256=sha(source), source=identity(source_file),
        compiler=identity(compiler), identical_empty_path_compiles=2, text_bytes=text["size"],
        text_sha256=sha(text["data"]), abi=records)

def exports_for(rows):
    return [entry[0] for row in rows for entry in EXPECTED[row["role"]] if entry[1] == 2]

def linked_text(rows, shared):
    final = elf(Path(shared).read_bytes())
    text = final["sections"][".text"]
    assert not {name for name, row in final["symbols"].items() if name and row["section"] == 0}
    result, spans, metadata = {}, [], []
    for row in rows:
        assert identity(row["path"]) == {key: row[key] for key in ("path", "bytes", "sha256")}
        parsed, records = inspect(row["path"], row["role"])
        original = parsed["sections"][".text"]
        exported = [entry[0] for entry in EXPECTED[row["role"]] if entry[1] == 2]
        bases = set()
        for name in exported:
            symbol, loaded = parsed["symbols"][name], final["symbols"][name]
            assert all(loaded[key] == symbol[key] for key in ("info", "other", "size"))
            assert loaded["section"] == text["index"]
            bases.add(loaded["value"] - symbol["value"])
        assert len(bases) == 1
        base = bases.pop()
        wanted, calls, touched = bytearray(original["data"]), [], set()
        imports = {entry[0]: entry[6] for entry in EXPECTED[row["role"]] if entry[1] == 1}
        observed_counts = {name: 0 for name in imports}
        for offset, info, addend in struct.iter_unpack("<QQq", parsed["sections"].get(
                ".rela.text", dict(data=b""))["data"]):
            assert info & 0xffffffff == 4 and addend == -4
            assert 1 <= offset and offset + 4 <= len(wanted)
            assert wanted[offset - 1] == 0xe8 and wanted[offset:offset + 4] == bytes(4)
            operand = set(range(offset, offset + 4))
            assert not operand & touched
            touched |= operand
            target = parsed["records"][info >> 32]
            assert target["section"] == 0 and target["name"] in imports
            linked_target = final["symbols"][target["name"]]
            assert linked_target["info"] == 18 and linked_target["section"] == text["index"]
            displacement = linked_target["value"] + addend - base - offset
            assert -(1 << 31) <= displacement < 1 << 31
            struct.pack_into("<i", wanted, offset, displacement)
            observed_counts[target["name"]] += 1
            calls.append(dict(offset=offset, target=target["name"], displacement=displacement))
        assert observed_counts == imports
        inside = base - text["address"]
        assert 0 <= inside and inside + len(wanted) <= text["size"]
        assert text["data"][inside:inside + len(wanted)] == wanted
        spans.append((base, base + len(wanted)))
        metadata.append(parsed["sections"][".hia.abi"]["data"])
        result[row["role"]] = dict(complete_text_bytes=len(wanted), linked_base=base,
            original_text_sha256=sha(original["data"]), linked_text_sha256=sha(wanted),
            exports={name: final["symbols"][name]["value"] for name in exported},
            relocations=calls, only_declared_rel32_changes=True)
    spans.sort()
    assert all(left[1] <= right[0] for left, right in zip(spans, spans[1:]))
    assert final["sections"][".hia.abi"]["data"] == b"".join(metadata)
    return result

def admit_link(report, output, rows, gate, gate_receipt):
    output.mkdir()
    paths, digests = [Path(row["path"]) for row in rows], [row["sha256"] for row in rows]
    records = sum(len(EXPECTED[row["role"]]) for row in rows)
    relocs = sum(entry[6] for row in rows for entry in EXPECTED[row["role"]] if entry[1] == 1)
    with snapshots.sealed_objects(paths, digests) as sealed:
        payload = bundle(sealed["payloads"])
        code, answer, workspace = gate_call(gate, payload)
        for name, raw in (("bundle.bin", payload), ("gate-output.bin", answer), ("gate-workspace.bin", workspace)):
            (output / name).write_bytes(raw)
        assert code == 0 and answer[:8] == b"HIALVO01"
        assert struct.unpack_from("<3Q", answer, 8) == (len(rows), records, relocs)
        assert struct.unpack_from("<" + "Q" * len(rows), answer, 32) == tuple(range(len(rows)))
        assert answer[32 + 8 * len(rows):] == bytes(224 - 8 * len(rows))
        snapshots.verify_originals(paths, sealed["payloads"])
        library = output / "subject.so"
        linker = identity(Path(shutil.which("ld")).resolve())
        command(report, output, "subject-link", [linker["path"], "-shared", "--hash-style=gnu",
            "--no-undefined", "-Bsymbolic", "-z", "noexecstack", "-o", library, *sealed["paths"]],
            pass_fds=sealed["descriptors"])
        assert identity(linker["path"]) == linker
        raw = library.read_bytes()
        loader = ordinary.validate(raw, elf(raw), exports_for(rows))
        binding = linked_text(rows, library)
        snapshots.verify_originals(paths, sealed["payloads"])
        return dict(objects=len(rows), records=records, relocations=relocs,
            dependency_order=list(range(len(rows))), prelink=gate_receipt, code=code,
            admitted_object_sha256=digests, immutable_object_seals=sealed["seals"],
            complete_metadata_concatenated=True, original_inputs_preserved=True,
            shared=identity(library), linker=linker, loader=loader, text_binding=binding,
            bundle=identity(output / "bundle.bin"), gate_output=identity(output / "gate-output.bin"),
            gate_workspace=identity(output / "gate-workspace.bin"),
            subject_loaded_before_ordinary_validation=False)

def measure_stack(shared, exports):
    raw = Path(shared).read_bytes()
    parsed = elf(raw)
    section = parsed["sections"][".text"]
    symbols = {name: row["value"] for name, row in parsed["symbols"].items()}
    decoder = Path(shutil.which("objdump")).resolve()
    policy = stack.load_policy()
    assert (policy["minimum_capacity_multiple"], policy["additional_reserve_bytes"]) == (3, 4096)
    instructions = stack.decode(section["data"], section["address"], decoder)
    results = {}
    for name in exports:
        analyzer = stack.Analyzer(instructions, [(section["address"], section["address"] + section["size"])],
                                  symbols, -1, 65536)
        bound = analyzer.function(symbols[name])
        assert bound["return_sites"] > 0 and not analyzer.handoff_sites
        required = 3 * (bound["bytes"] + 8) + 4096
        assert required <= 65536, (name, required)
        results[name] = dict(stack_bytes=bound["bytes"], external_return_bytes=8,
            required_bytes=required, complete_reachable_functions=len(analyzer.functions),
            critical_chain=bound["chain"], policy_passed=True)
    assert Path(shared).read_bytes() == raw
    return dict(status="PASS", fixed_stack_bytes=65536, minimum_capacity_multiple=3,
        additional_reserve_bytes=4096, exports=results, policy=identity(stack.POLICY),
        decoder=identity(decoder), full_runtime_stack_qualification=False)

def build(output, args):
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status="BUILDING", output=str(output), commands=[],
        native_subject_calls=0, guest_calls=0, default_runtime_changed=False,
        mixed_profile_kernel_gate_claimed=False, full_linux_acceptance="HOLD")
    try:
        report["author"] = author.check()
        report["qualifications"] = dict(views=views.validate_compiler(args.views_compiler_dir),
                                       disjoint=disjoint.validate_compiler(args.disjoint_compiler_dir))
        core = args.core_compiler.resolve()
        report["core_compiler"] = identity(core)
        compiler_paths = dict(views=args.views_compiler_dir.resolve() / "compiler-rebuilt-2",
                              disjoint=args.disjoint_compiler_dir.resolve() / "compiler-rebuilt-2")
        report["objects"] = [
            compile_pair(report, output, "linear", compiler_paths["views"], (ROOT / author.base.LINEAR).read_bytes()),
            compile_pair(report, output, "string", compiler_paths["disjoint"], (ROOT / author.PROVIDER_REL).read_bytes()),
            compile_pair(report, output, "caller", compiler_paths["disjoint"], (ROOT / author.SOURCE_REL).read_bytes()),
            compile_pair(report, output, "original", compiler_paths["disjoint"], (ROOT / author.previous.SOURCE_REL).read_bytes())]
        gate_dir = output / "gate"
        gate_dir.mkdir()
        gate_library, gate, gate_receipt = prelink.load_gate(gate_dir, core)
        candidate_rows = report["objects"][:3]
        original_rows = [report["objects"][0], report["objects"][3]]
        report["candidate"] = admit_link(report, output / "candidate", candidate_rows, gate, gate_receipt)
        report["original"] = admit_link(report, output / "original", original_rows, gate, gate_receipt)
        assert (report["candidate"]["objects"], report["candidate"]["records"],
                report["candidate"]["relocations"]) == (3, 10, 2)
        report["candidate_stack"] = measure_stack(report["candidate"]["shared"]["path"], exports_for(candidate_rows))
        report["original_stack"] = measure_stack(report["original"]["shared"]["path"], exports_for(original_rows))
        for name in ("views", "disjoint"):
            assert globals()[name].validate_compiler(getattr(args, name + "_compiler_dir")) == report["qualifications"][name]
        assert identity(core) == report["core_compiler"]
        report.update(status="BUILT", deterministic_subject_compiler_invocations=8,
                      gate_compiler_invocations=1, subject_loads=0)
    except BaseException as error:
        report.update(status="FAIL", error=repr(error))
        raise
    finally:
        write_json(output / "report.json", report)
    return report

class Loaded:
    def __init__(self, report, name):
        self.report, self.name = report, name
        graph = report[name]
        assert identity(graph["shared"]["path"]) == graph["shared"]
        self.path = Path(graph["shared"]["path"])
        self.raw = self.path.read_bytes()
        rows = report["objects"][:3] if name == "candidate" else [report["objects"][0], report["objects"][3]]
        assert linked_text(rows, self.path) == graph["text_binding"]
        parsed = elf(self.raw)
        ordinary.validate(self.raw, parsed, exports_for(rows))
        self.library = C.CDLL(str(self.path))
        self.export = author.EXPORT if name == "candidate" else author.previous.EXPORT
        self.function = getattr(self.library, self.export)
        self.function.argtypes = parameter_ffi(("readbuf", "mutbuf", "readbuf"))
        self.function.restype = C.c_uint64
        self.text = parsed["sections"][".text"]
        self.base = C.cast(self.function, C.c_void_p).value - parsed["symbols"][self.export]["value"]
        self.check()

    def check(self):
        assert C.string_at(self.base + self.text["address"], self.text["size"]) == self.text["data"]
        assert self.path.read_bytes() == self.raw

def verify(report, *, decode_stack=True):
    assert report["schema"] == SCHEMA and report["status"] == "BUILT"
    assert report["native_subject_calls"] == report["guest_calls"] == report["subject_loads"] == 0
    assert report["default_runtime_changed"] is False and report["full_linux_acceptance"] == "HOLD"
    assert report["author"] == author.check()
    for row in report["objects"]:
        parsed, records = inspect(row["path"], row["role"])
        assert records == row["abi"] and identity(row["path"]) == {
            key: row[key] for key in ("path", "bytes", "sha256")}
        assert identity(row["source"]["path"]) == row["source"]
        assert sha(Path(row["source"]["path"]).read_bytes()) == row["source_sha256"]
        assert identity(row["compiler"]["path"]) == row["compiler"]
    for name, rows in (("candidate", report["objects"][:3]), ("original", [report["objects"][0], report["objects"][3]])):
        graph = report[name]
        for key in ("shared", "linker", "bundle", "gate_output", "gate_workspace"):
            assert identity(graph[key]["path"]) == graph[key]
        payload = bundle([Path(row["path"]).read_bytes() for row in rows])
        assert Path(graph["bundle"]["path"]).read_bytes() == payload
        answer = Path(graph["gate_output"]["path"]).read_bytes()
        assert answer[:8] == b"HIALVO01" and graph["code"] == 0
        assert struct.unpack_from("<3Q", answer, 8) == (graph["objects"], graph["records"], graph["relocations"])
        assert graph["dependency_order"] == list(range(len(rows)))
        assert struct.unpack_from("<" + "Q" * len(rows), answer, 32) == tuple(range(len(rows)))
        assert answer[32 + 8 * len(rows):] == bytes(224 - 8 * len(rows))
        assert linked_text(rows, graph["shared"]["path"]) == graph["text_binding"]
        raw = Path(graph["shared"]["path"]).read_bytes()
        assert ordinary.validate(raw, elf(raw), exports_for(rows)) == graph["loader"]
        if decode_stack:
            assert measure_stack(graph["shared"]["path"], exports_for(rows)) == report[name + "_stack"]
    return report
