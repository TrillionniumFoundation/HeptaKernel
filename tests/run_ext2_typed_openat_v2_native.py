#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Fresh complete v2 openat + original linear-provider native qualification."""
from __future__ import annotations
import argparse
import ctypes as C
import gzip
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import traceback

if not __debug__ or sys.flags.optimize:
    raise SystemExit("Assertions required")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import author_ext2_typed_openat_v2 as author
import bootstrap_hia_link_disjoint as disjoint
import bootstrap_hia_link_views as views
import check_disk_init_boot_stack as stack
import ext2_typed_openat_v2_cases as cases
import ext2_typed_openat_v2_reference as reference
import hia_object_snapshot as snapshot_tools
import hia_ordinary_elf as ordinary_elf
import hia_view_prelink24 as prelink
from hia_link_scalar_support import elf, gate_call
from hia_link_views_support import GuardedView, abi_records, bundle, parameter_ffi

EXPORTS = (author.previous.IMPORT, author.EXPORT)
EXPECTED_RECORDS = {
    "linear": [[EXPORTS[0], 2, [6, 6, 7], 1, 14, 6, 0, 1]],
    "openat": [[EXPORTS[1], 2, [6, 7, 6], 1, 14, 6, 0, 1],
               [EXPORTS[0], 1, [6, 6, 7], 1, 14, 6, 1, 1]],
}


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")


def command(report, output, label, argv, *, source=None, environment=None, pass_fds=()):
    result = subprocess.run(list(map(str, argv)), input=source, env=environment,
                            capture_output=True, timeout=120, pass_fds=pass_fds)
    stdout, stderr = output / (label + ".stdout"), output / (label + ".stderr")
    stdout.write_bytes(result.stdout)
    stderr.write_bytes(result.stderr)
    report["commands"].append(dict(label=label, argv=list(map(str, argv)),
        returncode=result.returncode, environment=environment,
        stdout=identity(stdout), stderr=identity(stderr)))
    assert result.returncode == 0, (label, result.returncode, result.stderr.decode(errors="replace"))
    return result.stdout


def compile_pair(report, output, role, compiler, source):
    (output / (role + ".hepta")).write_bytes(source)
    raw = [command(report, output, role + ".compile-" + str(index), [compiler],
                   source=source, environment={"PATH": ""}) for index in range(2)]
    assert raw[0] == raw[1]
    path = output / (role + ".o")
    path.write_bytes(raw[0])
    parsed, records = elf(raw[0]), abi_records(path)
    assert struct.unpack_from("<HHI", raw[0], 16) == (1, 62, 1)
    actual = [[row[key] for key in ("name", "kind", "parameters", "result", "effects",
                                   "register_words", "calls", "contract")] for row in records]
    assert actual == EXPECTED_RECORDS[role], actual
    section = parsed["sections"][".text"]
    exports = {name for name, row in parsed["symbols"].items()
               if row["info"] == 18 and row["section"] == section["index"]}
    imports = {name for name, row in parsed["symbols"].items() if name and row["section"] == 0}
    assert exports == {EXPORTS[0 if role == "linear" else 1]}
    assert imports == (set() if role == "linear" else {EXPORTS[0]})
    metadata = parsed["sections"][".hia.abi"]
    assert (metadata["type"], metadata["flags"], metadata["alignment"], metadata["size"]) == (
        1, 0, 8, 32 + 320 * len(records))
    relocation = parsed["sections"].get(".rela.text", dict(size=0, data=b""))
    assert relocation["size"] == (0 if role == "linear" else 24)
    assert all(not row["size"] or name == ".rela.text"
               for name, row in parsed["sections"].items() if row["type"] in (4, 9))
    return dict(role=role, **identity(path), source_sha256=sha(source),
                compiler=identity(compiler), identical_empty_path_compiles=2,
                text_bytes=section["size"], text_sha256=sha(section["data"]), abi=records)


def linked_text(rows, shared):
    final = elf(shared.read_bytes())
    section = final["sections"][".text"]
    assert not {name for name, row in final["symbols"].items() if name and row["section"] == 0}
    result, intervals, metadata = {}, [], []
    for row, exported in zip(rows, EXPORTS, strict=True):
        raw = Path(row["path"]).read_bytes()
        assert sha(raw) == row["sha256"]
        parsed = elf(raw)
        original = parsed["sections"][".text"]
        symbol = parsed["symbols"][exported]
        linked = final["symbols"][exported]
        assert linked["size"] == symbol["size"] and linked["info"] == symbol["info"] == 18
        base = linked["value"] - symbol["value"]
        expected = bytearray(original["data"])
        relocations = []
        for offset, info, addend in struct.iter_unpack("<QQq", parsed["sections"].get(
                ".rela.text", dict(data=b""))["data"]):
            assert info & 0xffffffff == 4 and addend == -4
            assert 1 <= offset and offset + 4 <= len(expected)
            assert expected[offset - 1] == 0xe8 and expected[offset:offset + 4] == bytes(4)
            target = parsed["records"][info >> 32]
            assert target["section"] == 0 and target["name"] == EXPORTS[0]
            destination = final["symbols"][target["name"]]["value"]
            displacement = destination + addend - base - offset
            assert -(1 << 31) <= displacement < 1 << 31
            struct.pack_into("<i", expected, offset, displacement)
            relocations.append(dict(offset=offset, target=target["name"], displacement=displacement))
        assert len(relocations) == (0 if row["role"] == "linear" else 1)
        inside = base - section["address"]
        assert 0 <= inside and inside + len(expected) <= section["size"]
        assert section["data"][inside:inside + len(expected)] == expected
        intervals.append((base, base + len(expected)))
        metadata.append(parsed["sections"][".hia.abi"]["data"])
        result[row["role"]] = dict(complete_text_bytes=len(expected), linked_base=base,
            original_text_sha256=sha(original["data"]), linked_text_sha256=sha(expected),
            relocations=relocations, only_declared_rel32_changes=True)
    intervals.sort()
    assert intervals[0][1] <= intervals[1][0]
    assert final["sections"][".hia.abi"]["data"] == b"".join(metadata)
    return result


def admit_link(report, output, core, rows):
    paths = [Path(row["path"]) for row in rows]
    with snapshot_tools.sealed_objects(paths, [row["sha256"] for row in rows]) as snap:
        gate_library, function, receipt = prelink.load_gate(output, core)
        payload = bundle(snap["payloads"])
        code, answer, workspace = gate_call(function, payload)
        for name, raw in (("bundle.bin", payload), ("gate-output.bin", answer), ("gate-workspace.bin", workspace)):
            (output / name).write_bytes(raw)
        assert code == 0 and answer[:8] == b"HIALVO01"
        assert struct.unpack_from("<3Q", answer, 8) == (2, 3, 1)
        assert struct.unpack_from("<2Q", answer, 32) == (0, 1)
        assert answer[48:] == bytes(208)
        snapshot_tools.verify_originals(paths, snap["payloads"])
        shared = output / "openat-v2.so"
        ld = Path(shutil.which("ld")).resolve()
        linker = identity(ld)
        command(report, output, "subject-link", [ld, "-shared", "--hash-style=gnu", "--no-undefined",
            "-Bsymbolic", "-z", "noexecstack", "-o", shared, *snap["paths"]],
            pass_fds=snap["descriptors"])
        assert identity(ld) == linker
        raw = shared.read_bytes()
        loader = ordinary_elf.validate(raw, elf(raw), EXPORTS)
        binding = linked_text(rows, shared)
        snapshot_tools.verify_originals(paths, snap["payloads"])
        report["graph"] = dict(prelink=receipt, code=code, objects=2, records=3, relocations=1,
            dependency_order=[0, 1], immutable_object_seals=snap["seals"],
            admitted_object_sha256=snap["sha256"], loader=loader, text_binding=binding,
            shared=identity(shared), linker=linker, complete_metadata_concatenated=True,
            subject_loaded_before_ordinary_validation=False)
    return shared


def measure_stack(shared):
    raw = shared.read_bytes()
    parsed = elf(raw)
    section = parsed["sections"][".text"]
    symbols = {name: row["value"] for name, row in parsed["symbols"].items()}
    decoder = Path(shutil.which("objdump")).resolve()
    policy = stack.load_policy()
    assert (policy["minimum_capacity_multiple"], policy["additional_reserve_bytes"]) == (3, 4096)
    instructions = stack.decode(section["data"], section["address"], decoder)
    results = {}
    for name in EXPORTS:
        analyzer = stack.Analyzer(instructions, [(section["address"], section["address"] + section["size"])],
                                  symbols, -1, 65536)
        bound = analyzer.function(symbols[name])
        assert bound["return_sites"] > 0 and not analyzer.handoff_sites
        required = 3 * (bound["bytes"] + 8) + 4096
        assert required <= 65536, (name, required)
        results[name] = dict(stack_bytes=bound["bytes"], external_return_bytes=8,
            required_bytes=required, complete_reachable_functions=len(analyzer.functions),
            critical_chain=bound["chain"], policy_passed=True)
    assert shared.read_bytes() == raw
    return dict(status="PASS", fixed_stack_bytes=65536, minimum_capacity_multiple=3,
        additional_reserve_bytes=4096, exports=results, policy=identity(stack.POLICY), decoder=identity(decoder),
        full_runtime_stack_qualification=False)


class BlobStore:
    def __init__(self, directory):
        self.directory = directory
        directory.mkdir()
        self.identities = {}

    def put(self, raw):
        digest = sha(raw)
        if digest not in self.identities:
            path = self.directory / (digest + ".gz")
            path.write_bytes(gzip.compress(raw, mtime=0))
            assert gzip.decompress(path.read_bytes()) == raw
            self.identities[digest] = dict(bytes=len(raw), archive=identity(path))
        return digest


def native_call(function, row, expected, store):
    code, wanted = expected
    inputs = tuple(row[key] for key in ("image", "context", "path"))
    buffers, arguments, roots = [], [], []
    try:
        for index, raw in enumerate(inputs):
            view = GuardedView(raw, readonly=index != 1, guard_end=True, salt=0xa5 + 11 * index)
            buffers.append(view)
            arguments.extend((view.address, view.length))
        actual = function(*arguments)
        assert actual == code, (row["name"], actual, code)
        for index, (view, expected_raw) in enumerate(zip(buffers, wanted, strict=True)):
            complete = view.mapping[view.prefix:view.prefix + view.accessible_size]
            expected_complete = bytearray(view.initial)
            expected_complete[view.offset:view.offset + view.length] = expected_raw
            assert complete == expected_complete, (row["name"], index, "complete mapping mismatch")
            raw = complete[view.offset:view.offset + view.length]
            roots.append(dict(input=store.put(inputs[index]), expected=store.put(expected_raw),
                actual=store.put(raw), bytes=len(raw), readonly_mapping=view.readonly,
                complete_mapping_sha256=sha(complete), canaries_unchanged=True,
                exact_end_prot_none=True))
        return dict(name=row["name"], actual=actual, expected=code, roots=roots,
                    complete_roots_and_canaries_match=True)
    finally:
        for view in buffers:
            view.close()


def all_cases():
    for row in cases.selected_cases():
        yield "parent-v2", row, reference.expected(row)
    # Parent-free original cases have precisely the frozen v1 semantics.
    for row in cases.previous.selected_cases():
        prefix = row["path"].split(b"\0", 1)[0]
        if b".." not in prefix.split(b"/"):
            yield "retained-v1", row, cases.previous.expected(row)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core-compiler-dir", required=True, type=Path)
    parser.add_argument("--views-compiler-dir", required=True, type=Path)
    parser.add_argument("--disjoint-compiler-dir", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    report = dict(schema="heptakernel.ext2-typed-openat-v2-native.v1", status="FAIL",
        commands=[], native_subject_calls=0, guest_calls=0, default_runtime_changed=False,
        complete_kernel_rewrite=False, output=str(output))
    try:
        report["author"] = author.check()
        report["qualifications"] = dict(views=views.validate_compiler(args.views_compiler_dir),
                                        disjoint=disjoint.validate_compiler(args.disjoint_compiler_dir))
        core = args.core_compiler_dir.resolve() / "native-compiler-rebuilt-2"
        report["core_compiler"] = identity(core)
        paths = set(author.source_paths()) | set(cases.previous.source_paths()) | set(stack.source_paths())
        paths.update(Path(module.__file__).resolve() for module in tuple(sys.modules.values())
                     if getattr(module, "__file__", None) and Path(module.__file__).resolve().is_relative_to(ROOT))
        paths.update((prelink.LOCK_PATH, prelink.SOURCE, views.LOCK_PATH, disjoint.LOCK_PATH))
        paths = {(ROOT / path).resolve() for path in paths}
        report["source_inputs"] = {str(path.relative_to(ROOT)): sha(path.read_bytes()) for path in sorted(paths)}
        for path in sorted(paths):
            destination = output / "inputs" / path.relative_to(ROOT)
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(path.read_bytes())
        rows = [compile_pair(report, output, "linear", args.views_compiler_dir.resolve() / "compiler-rebuilt-2",
                             (ROOT / author.previous.LINEAR).read_bytes()),
                compile_pair(report, output, "openat", args.disjoint_compiler_dir.resolve() / "compiler-rebuilt-2",
                             (ROOT / author.SOURCE_REL).read_bytes())]
        report["objects"] = rows
        shared = admit_link(report, output, core, rows)
        report["stack"] = measure_stack(shared)
        write_json(output / "report.json", report)
        library = C.CDLL(str(shared))
        function = getattr(library, author.EXPORT)
        function.argtypes = parameter_ffi(("readbuf", "mutbuf", "readbuf"))
        function.restype = C.c_uint64
        parsed = elf(shared.read_bytes())
        section = parsed["sections"][".text"]
        loaded_base = C.cast(function, C.c_void_p).value - parsed["symbols"][author.EXPORT]["value"]
        assert C.string_at(loaded_base + section["address"], section["size"]) == section["data"]
        store = BlobStore(output / "roots")
        counts = {}
        with (output / "calls.jsonl").open("x") as ledger:
            for group, row, expected in all_cases():
                observed = native_call(function, row, expected, store)
                observed["group"] = group
                ledger.write(json.dumps(observed, sort_keys=True) + "\n")
                ledger.flush()
                report["native_subject_calls"] += 1
                counts[group] = counts.get(group, 0) + 1
        assert C.string_at(loaded_base + section["address"], section["size"]) == section["data"]
        assert identity(shared) == report["graph"]["shared"]
        assert report["source_inputs"] == {name: sha((ROOT / name).read_bytes()) for name in report["source_inputs"]}
        assert views.validate_compiler(args.views_compiler_dir) == report["qualifications"]["views"]
        assert disjoint.validate_compiler(args.disjoint_compiler_dir) == report["qualifications"]["disjoint"]
        assert identity(core) == report["core_compiler"]
        write_json(output / "root-blobs.json", store.identities)
        report.update(status="PASS", cases=counts, calls=identity(output / "calls.jsonl"),
            root_blob_manifest=identity(output / "root-blobs.json"), unique_complete_root_blobs=len(store.identities),
            complete_loaded_text_unchanged=True, all_source_inputs_reread_unchanged=True,
            native_complete_public_export=True, original_linear_provider_preserved=True)
    except BaseException as error:
        report.update(error=repr(error), traceback=traceback.format_exc())
        raise
    finally:
        write_json(output / "report.json", report)
        print(json.dumps({key: report[key] for key in ("status", "native_subject_calls", "output")}, sort_keys=True))


if __name__ == "__main__":
    main()
