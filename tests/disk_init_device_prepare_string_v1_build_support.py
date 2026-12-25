#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build the real device preparation coordinator and complete HIA string provider."""
from __future__ import annotations

import argparse
import ctypes as C
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Native integration verification requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
import hia_primitives_native as native

SOURCE = ROOT / "src/disk_init_device_prepare_string_v1.hepta"
ABI = ROOT / "compatibility/disk-init-device-prepare-string-v1-abi.json"
ORIGINAL = ROOT / "src/disk_init_device_prepare.hepta"
PROVIDER_SOURCE = ROOT / "src/linux_string_v1.hepta"
PROVIDER_ABI = ROOT / "compatibility/native-linux-string-v1-abi.json"
EXPORT = "native_disk_init_device_prepare_string_v1"
PROVIDER = "native_linux_memset_v1"
SCHEMA = "heptakernel.disk-init-device-prepare-string-v1-native.v1"
PARAMETERS = {"memset": [7, 1, 1, 1], "memcpy": [6, 7, 1],
              "memmove": [7, 1, 1, 1], "memcmp": [6, 6, 1],
              "memscan": [6, 1, 1], "memchr_inv": [6, 1, 1], "strnlen": [6, 1]}
PROVIDER_EXPORTS = {"native_linux_" + name + "_v1": dict(parameters=params,
    effects=14 if name in ("memset", "memcpy", "memmove") else 10)
    for name, params in PARAMETERS.items()}
EXPORTS = {EXPORT: dict(parameters=[7, 7], effects=14), **PROVIDER_EXPORTS}
sha, identity, require, save, elf = native.sha, native.identity, native.require, native.save, native.elf
ALIGNMENT_NOPS = {bytes.fromhex(value) for value in (
    "90", "6690", "0f1f00", "0f1f4000", "0f1f440000", "660f1f440000",
    "0f1f8000000000", "0f1f840000000000", "660f1f840000000000")}
ALIGNMENT_NOPS.update(bytes([0x66]) * count + bytes.fromhex("2e0f1f840000000000") for count in range(1, 7))


def expected_source():
    old = ORIGINAL.read_text()
    text = old.replace("native_disk_init_device_prepare", EXPORT)
    text = text.replace("device_prepare_read_word", "device_prepare_string_v1_read_word")
    text = text.replace("device_prepare_write_word", "device_prepare_string_v1_write_word")
    head = "exports(" + EXPORT + ")\n"
    text = text.replace(head, head + "import native_linux_memset_v1(mutbuf,u64,u64,u64) -> (u64) effects(read,write,trap)\n", 1)
    first, last = text.index("block clear("), text.index("block publish(")
    replacement = '''block clear(clear_runtime:mutbuf,clear_device:mutbuf)
  zero_word:u64 = const() {"value":0}
  clear_count:u64 = const() {"value":256}
  status:u64 = call(clear_device,zero_word,zero_word,clear_count) {"function":"native_linux_memset_v1"}
  status_ok:bool = compare.eq(status,zero_word)
  branch status_ok publish(clear_runtime) failed(status)
block failed(provider_status:u64)
  ret(provider_status)
'''
    return (text[:first] + replacement + text[last:]).encode()


def source_binding():
    contract = json.loads(ABI.read_bytes())
    previous = json.loads((ROOT / "compatibility/disk-init-device-prepare-abi.json").read_bytes())
    require(sha(ORIGINAL.read_bytes()) == previous["source_sha256"] == contract["original_source_sha256"],
            "Original device preparation changed")
    require(SOURCE.read_bytes() == expected_source() and sha(SOURCE.read_bytes()) == contract["source_sha256"],
            "Coordinator differs from exact loop replacement")
    require(contract["schema"] == "heptakernel.disk-init-device-prepare-string-v1-abi.v1" and
            contract["source"] == str(SOURCE.relative_to(ROOT)) and contract["export"] == EXPORT and
            contract["profile"] == "hepta.hia.program.disjoint.v1", "Coordinator identity differs")
    require((contract["parameters"], contract["result"], contract["effects"], contract["register_words"]) ==
            ([7, 7], 1, 14, 4), "Coordinator ABI differs")
    require(contract["exact_root_bytes"] == [512, 256] and contract["shape_refusal"] == (1 << 64) - 22 and
            contract["success"] == 0 and contract["changed_runtime_bytes"] == 24 and
            contract["preserved_runtime_bytes"] == 488, "Coordinator behavior differs")
    require(contract["imports"] == {PROVIDER: dict(parameters=[7, 1, 1, 1], result=1,
            effects=14, calls=1, register_words=5)}, "Provider signature differs")
    require(contract["closed_graph"] == dict(objects=2, abi_records=9, external_calls=1, native_gate_capacity=24),
            "Closed graph differs")
    require(contract["clear_arguments"] == dict(offset=0, value=0, count=256) and
            contract["runtime_fields"] == dict(device_admitted=144, phase=16, snapshot_count=48) and
            contract["publication_order"] == ["clear_device_256", "check_full_u64_provider_status",
                "device_admitted_1", "phase_3", "snapshot_count_wrap_u64"], "Publication contract differs")
    require(contract["original_source"] == str(ORIGINAL.relative_to(ROOT)) and
            contract["provider_source"] == str(PROVIDER_SOURCE.relative_to(ROOT)) and
            contract["no_device_rollback_claim_on_provider_failure"] is True, "Provider ownership differs")
    require(sha(PROVIDER_SOURCE.read_bytes()) == contract["provider_source_sha256"] and
            json.loads(PROVIDER_ABI.read_bytes())["exports"] == PROVIDER_EXPORTS,
            "Complete string provider changed")
    require(contract["provider_complete_object_required"] is True and
            contract["provider_nonzero_status_propagated_before_publication"] is True and
            contract["default_runtime_integrated"] is False and contract["guest_executions"] == 0 and
            contract["full_linux_acceptance"] == "HOLD", "Component scope differs")
    return dict(source=identity(SOURCE), abi=identity(ABI), original=identity(ORIGINAL),
                provider_source=identity(PROVIDER_SOURCE), provider_abi=identity(PROVIDER_ABI), contract=contract)


def source_paths():
    paths = {SOURCE, ABI, ORIGINAL, PROVIDER_SOURCE, PROVIDER_ABI, Path(__file__).resolve(),
        ROOT / "compatibility/disk-init-device-prepare-abi.json", Path(native.__file__).resolve(),
        ROOT / "tools/build_hia_vfs_linked_io.py", ROOT / "tools/hia_object_snapshot.py",
        ROOT / "tools/hia_ordinary_elf.py", ROOT / "tools/hia_view_prelink24.py",
        ROOT / "tests/hia_link_scalar_support.py", ROOT / "tests/hia_link_views_support.py",
        ROOT / "tests/test_hia_link_scalar.py", ROOT / "tests/virtio_blk_legacy_support.py",
        ROOT / "compatibility/hia-toolchain-lock.json", native.prelink.SOURCE, native.prelink.LOCK_PATH,
        *native.disjoint.input_paths(), *native.stack.source_paths()}
    paths.update(ROOT / name for name in native.prelink.load_lock()["preserved_inputs"])
    return sorted(paths)


def inspect_caller(path):
    raw = Path(path).read_bytes()
    require(struct.unpack_from("<HHI", raw, 16) == (1, 62, 1), "Caller is not x86-64 ET_REL")
    parsed = elf(raw); text = parsed["sections"][".text"]
    require((text["type"], text["flags"]) == (1, 6), "Caller text differs")
    public = {name for name, row in parsed["symbols"].items() if row["info"] == 18 and row["section"] == text["index"]}
    require(public == {EXPORT}, "Caller export differs")
    require({row["name"] for row in parsed["records"] if row["name"] and row["section"] == 0} == {PROVIDER},
            "Caller undefined-symbol set differs")
    records = native.abi_records(path)
    require(len(records) == 2 and {r["name"] for r in records} == {EXPORT, PROVIDER}, "Caller ABI inventory differs")
    for row in records:
        exporting = row["name"] == EXPORT
        expected = dict(kind=2 if exporting else 1, parameters=[7, 7] if exporting else [7, 1, 1, 1],
                        result=1, effects=14, calls=0 if exporting else 1, contract=1,
                        register_words=4 if exporting else 5)
        require(all(row[key] == value for key, value in expected.items()), "Caller ABI fields differ")
        require(0 <= row["symbol"] < len(parsed["records"]), "Caller ABI symbol escapes table")
        symbol = parsed["records"][row["symbol"]]
        require(symbol["name"] == row["name"] and symbol["section"] == (text["index"] if exporting else 0),
                "Caller ABI symbol binding differs")
    relocation = parsed["sections"][".rela.text"]
    require(relocation["size"] == relocation["stride"] == 24, "Caller must have one external call")
    require(all(not row["size"] or name == ".rela.text" for name, row in parsed["sections"].items()
                if row["type"] in (4, 9)), "Unexpected caller relocation section")
    offset, info, addend = struct.unpack("<QQq", relocation["data"])
    require(info & 0xffffffff == 4 and addend == -4 and 1 <= offset and offset + 4 <= text["size"] and
            text["data"][offset - 1:offset + 4] == b"\xe8" + bytes(4) and
            parsed["records"][info >> 32]["name"] == PROVIDER, "Caller relocation differs")
    return parsed


def bind_objects(paths, library, decoder):
    raw = Path(library).read_bytes(); linked = elf(raw)
    native.hia_ordinary_elf.validate(raw, linked, list(EXPORTS))
    text = linked["sections"][".text"]; cursor = text["address"]
    metadata = bytearray(); rows = []; padding = []
    for index, path in enumerate(paths):
        obj = inspect_caller(path) if index == 0 else native.inspect_object(path, PROVIDER_EXPORTS)
        original = obj["sections"][".text"]
        exports = {name: entry for name, entry in obj["symbols"].items()
                   if entry["info"] == 18 and entry["section"] == original["index"]}
        bases = {linked["symbols"][name]["value"] - entry["value"] for name, entry in exports.items()}
        require(len(bases) == 1, "Exports do not share one complete object base")
        base, = bases; alignment = original["alignment"]
        require(alignment > 0 and alignment & (alignment - 1) == 0 and
                base == (cursor + alignment - 1) // alignment * alignment, "Whole object placement differs")
        gap = text["data"][cursor - text["address"]:base - text["address"]]
        if gap:
            decoded = native.stack.decode(gap, cursor, decoder)
            require(all(instruction.raw in ALIGNMENT_NOPS for instruction in decoded.values()), "Unbound executable padding")
            padding.append(dict(address=cursor, hex=gap.hex()))
        wanted = bytearray(original["data"]); relocations = []
        section = obj["sections"].get(".rela.text", dict(data=b""))
        for offset, info, addend in struct.iter_unpack("<QQq", section["data"]):
            name = obj["records"][info >> 32]["name"]
            require(index == 0 and name == PROVIDER and info & 0xffffffff == 4 and addend == -4,
                    "Unexpected graph relocation")
            destination = linked["symbols"][name]["value"]
            displacement = destination + addend - base - offset
            require(-(1 << 31) <= displacement < 1 << 31, "Provider call is out of range")
            struct.pack_into("<i", wanted, offset, displacement)
            relocations.append(dict(offset=offset, target=name, address=destination, displacement=displacement))
        require(text["data"][base - text["address"]:base - text["address"] + len(wanted)] == wanted,
                "Complete linked object text differs")
        for name, entry in exports.items():
            require(all(linked["symbols"][name][key] == entry[key] for key in ("info", "other", "size")),
                    "Linked export properties differ")
        abi = obj["sections"][".hia.abi"]
        metadata.extend(bytes((-len(metadata)) % abi["alignment"])); metadata.extend(abi["data"])
        rows.append(dict(path=str(path), object_sha256=sha(Path(path).read_bytes()), text_base=base,
            text_bytes=len(wanted), original_text_sha256=sha(original["data"]),
            loaded_text_sha256=sha(wanted), exports={name: linked["symbols"][name]["value"] for name in exports},
            relocations=relocations))
        cursor = base + len(wanted)
    require(cursor == text["address"] + text["size"], "Trailing executable bytes")
    require(linked["sections"][".hia.abi"]["data"] == metadata, "Complete linked metadata differs")
    return dict(objects=rows, padding=padding, text_bytes=text["size"], whole_text_sha256=sha(text["data"]),
                metadata_bytes=len(metadata), whole_metadata_sha256=sha(metadata))


def measure_stack(library, decoder):
    entries = native.reconstruct_stack(elf(Path(library).read_bytes()), EXPORTS, decoder)
    return dict(entries=entries, required_stack_bytes=max(row["required_stack_bytes"] for row in entries.values()),
                coordinator_body_bytes=entries[EXPORT]["body_bytes"],
                coordinator_required_stack_bytes=entries[EXPORT]["required_stack_bytes"], fixed_stack_bytes=65536)


def build(output, *, core_compiler, disjoint_compiler_dir, caller_source=None, provider_source=None, control_label=None):
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    production = caller_source is None and provider_source is None
    require(production == (control_label is None), "Control builds require an explicit label")
    report = dict(schema=SCHEMA, status="FAIL", output=str(output), production=production,
                  control_label=control_label, runtime_qualified=False, default_runtime_integrated=False,
                  guest_executions=0, full_linux_acceptance="HOLD")
    try:
        report["binding"] = source_binding()
        report["source_inputs"] = {str(p.relative_to(ROOT)): identity(p) for p in source_paths()}
        for name, row in report["source_inputs"].items():
            path = output / "inputs" / name; path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(Path(row["path"]).read_bytes())
        core, directory = Path(core_compiler).resolve(), Path(disjoint_compiler_dir).resolve()
        compiler = directory / "compiler-rebuilt-2"
        report["compilers"] = dict(core=identity(core), disjoint=identity(compiler))
        require(report["compilers"]["core"]["sha256"] == json.loads((ROOT / "compatibility/hia-toolchain-lock.json").read_bytes())["compiler_sha256"], "Core compiler differs")
        report["compiler_qualification"] = native.disjoint.validate_compiler(directory)
        report["tools"] = {name: identity(shutil.which(name)) for name in ("ld", "objdump")}
        objects = output / "objects"; objects.mkdir()
        report["caller"] = native.compile_twice(compiler, objects, "coordinator", SOURCE.read_bytes() if caller_source is None else caller_source)
        report["provider"] = native.compile_twice(compiler, objects, "linux-string", PROVIDER_SOURCE.read_bytes() if provider_source is None else provider_source)
        report["object_paths"] = [report[key]["path"] for key in ("caller", "provider")]
        report["object_sha256"] = [report[key]["object_sha256"] for key in ("caller", "provider")]
        inspect_caller(report["caller"]["path"]); native.inspect_object(report["provider"]["path"], PROVIDER_EXPORTS)
        admission = output / "admission"; admission.mkdir()
        library = output / "subject.so"
        with native.sealed_objects(report["object_paths"], report["object_sha256"]) as snapshot:
            gate_library, gate, receipt = native.prelink.load_gate(admission, core)
            payload = native.bundle(snapshot["payloads"]); code, answer, work = native.gate_call(gate, payload)
            for name, raw in (("bundle.bin", payload), ("gate-output.bin", answer), ("gate-workspace.bin", work)):
                (admission / name).write_bytes(raw)
            require(code == 0 and answer[:32] == b"HIALVO01" + struct.pack("<3Q", 2, 9, 1), "Two-object prelink refused")
            order = list(struct.unpack_from("<2Q", answer, 32))
            require(sorted(order) == [0, 1] and len(answer) == 256 and answer[48:] == bytes(208), "Prelink result differs")
            report["graph"] = dict(object_paths=report["object_paths"], object_sha256=report["object_sha256"],
                prelink=dict(code=code, objects=2, records=9, relocations=1, object_capacity=24,
                             order=order, native_gate=receipt, linux_memfd_seals=snapshot["seals"]))
            argv = [report["tools"]["ld"]["path"], "-shared", "--no-undefined", "-Bsymbolic", "--hash-style=gnu",
                    "--build-id=none", "-z", "noexecstack", "-o", str(library), *map(str, snapshot["paths"])]
            result = subprocess.run(argv, pass_fds=snapshot["descriptors"], capture_output=True, timeout=60)
            (output / "link.stdout").write_bytes(result.stdout); (output / "link.stderr").write_bytes(result.stderr)
            save(output / "link.json", dict(argv=argv, exit_code=result.returncode))
            require(result.returncode == 0 and not result.stderr, "Native link failed")
            native.verify_originals(report["object_paths"], snapshot["payloads"])
        report["library"] = identity(library)
        report["graph"]["linked"] = dict(path=str(library), shared_sha256=report["library"]["sha256"])
        report["native_text_binding"] = bind_objects(report["object_paths"], library, report["tools"]["objdump"]["path"])
        report["stack"] = measure_stack(library, report["tools"]["objdump"]["path"])
        report["artifacts"] = {str(p.relative_to(output)): identity(p) for p in sorted(output.rglob("*")) if p.is_file()}
        report.update(status="COMPILED", native_object_count=2, external_call_sites=1,
                      subject_compiler_invocations=4, subject_calls=0, subject_library_loads=0)
        verify(report, allow_control=not production)
    except BaseException as error:
        report.update(status="FAIL", error=repr(error)); raise
    finally:
        save(output / "report.json", report)
    return report


def verify(report, *, allow_control=False):
    require(report["schema"] == SCHEMA and report["status"] == "COMPILED", "Incomplete two-object build")
    require(report["production"] is True or allow_control, "Control graph cannot qualify production")
    require(report["production"] == (report["control_label"] is None), "Control label differs")
    require(report["binding"] == source_binding(), "Source binding differs")
    require(set(report["source_inputs"]) == {str(p.relative_to(ROOT)) for p in source_paths()}, "Source inventory differs")
    output = Path(report["output"])
    for name, row in report["source_inputs"].items():
        require(identity(row["path"]) == row and (output / "inputs" / name).read_bytes() == Path(row["path"]).read_bytes(), "Source input changed: " + name)
    for row in (*report["compilers"].values(), *report["tools"].values(), report["library"]):
        require(identity(row["path"]) == row, "Tool or library changed")
    require(report["compiler_qualification"] == native.disjoint.validate_compiler(Path(report["compilers"]["disjoint"]["path"]).parent), "Compiler qualification changed")
    require(report["compilers"]["core"]["sha256"] == json.loads((ROOT / "compatibility/hia-toolchain-lock.json").read_bytes())["compiler_sha256"], "Core differs")
    require(report["object_paths"] == [report[key]["path"] for key in ("caller", "provider")] and
            report["object_sha256"] == [report[key]["object_sha256"] for key in ("caller", "provider")], "Object inventory differs")
    payloads = []
    for key, stem, source in (("caller", "coordinator", SOURCE), ("provider", "linux-string", PROVIDER_SOURCE)):
        row = report[key]; raw = Path(row["path"]).read_bytes(); payloads.append(raw)
        retained_source = (output / "objects" / (stem + ".hepta")).read_bytes()
        require(sha(raw) == row["object_sha256"] and sha(retained_source) == row["source_sha256"] and
                row["compiler_sha256"] == report["compilers"]["disjoint"]["sha256"] and row["empty_PATH_identical_compiles"] == 2,
                "Compiler receipt differs")
        require(not report["production"] or retained_source == source.read_bytes(), "Production source differs")
        require(native.abi_records(row["path"]) == row["abi"], "Saved ABI differs")
        for index in range(2):
            require((output / "objects" / f"{stem}.compile-{index}.stdout").read_bytes() == raw and
                    not (output / "objects" / f"{stem}.compile-{index}.stderr").read_bytes(), "Double compilation differs")
    gate = report["graph"]["prelink"]
    require((gate["objects"], gate["records"], gate["relocations"], gate["code"], gate["object_capacity"], gate["linux_memfd_seals"]) == (2, 9, 1, 0, 24, 15), "Admission scope differs")
    require(sorted(gate["order"]) == [0, 1], "Admission order differs")
    require((output / "admission/bundle.bin").read_bytes() == native.bundle(payloads), "Admission input differs")
    require((output / "admission/gate-output.bin").read_bytes() == b"HIALVO01" + struct.pack("<5Q", 2, 9, 1, *gate["order"]) + bytes(208), "Admission output differs")
    require(report["graph"]["object_paths"] == report["object_paths"] and report["graph"]["object_sha256"] == report["object_sha256"] and
            report["graph"]["linked"] == dict(path=report["library"]["path"], shared_sha256=report["library"]["sha256"]), "Graph identity differs")
    for name, row in report["artifacts"].items():
        require(identity(output / name) == row, "Changed artifact: " + name)
    require(report["native_text_binding"] == bind_objects(report["object_paths"], report["library"]["path"], report["tools"]["objdump"]["path"]), "Text binding differs")
    require(report["stack"] == measure_stack(report["library"]["path"], report["tools"]["objdump"]["path"]), "Stack reconstruction differs")
    require(report["native_object_count"] == 2 and report["external_call_sites"] == 1 and report["subject_compiler_invocations"] == 4 and
            report["subject_calls"] == report["subject_library_loads"] == report["guest_executions"] == 0 and
            report["runtime_qualified"] is False and report["default_runtime_integrated"] is False and
            report["full_linux_acceptance"] == "HOLD", "Execution scope differs")
    return report


class Loaded:
    def __init__(self, report, *, allow_control=False):
        verify(report, allow_control=allow_control)
        self.library = C.CDLL(report["library"]["path"])
        self.function = getattr(self.library, EXPORT)
        self.function.argtypes = [C.c_void_p, C.c_uint64, C.c_void_p, C.c_uint64]
        self.function.restype = C.c_uint64
        parsed = elf(Path(report["library"]["path"]).read_bytes()); section = parsed["sections"][".text"]
        self.text = section["data"]
        self.address = C.cast(self.function, C.c_void_p).value - parsed["symbols"][EXPORT]["value"] + section["address"]
        self.check()

    def check(self):
        require(C.string_at(self.address, len(self.text)) == self.text, "Complete loaded graph text changed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--core-compiler", type=Path)
    parser.add_argument("--disjoint-compiler-dir", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--verify-only", type=Path)
    args = parser.parse_args()
    if args.verify_only:
        result = verify(json.loads(args.verify_only.read_bytes()))
    else:
        if not all((args.output, args.core_compiler, args.disjoint_compiler_dir)):
            parser.error("building requires output and both qualified compilers")
        result = build(args.output, core_compiler=args.core_compiler, disjoint_compiler_dir=args.disjoint_compiler_dir)
    print(json.dumps(dict(status=result["status"], objects=2, native_calls=0,
                          maximum_stack=result["stack"]["required_stack_bytes"])))


if __name__ == "__main__":
    main()
