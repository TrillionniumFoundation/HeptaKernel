#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read back joint-frame native evidence without compiling, linking or loading it.

The saved checker reconstructs byte expectations and rel32 text bindings. The
original loaded-memory observations remain historical evidence; this command
does not make a new observation of executable memory.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import copy
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Saved evidence requires assertions")
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import disk_init_exec_joint_frames_native_reference_v1 as reference
import run_disk_init_exec_joint_frames_native_v1 as native

SCHEMA = "heptakernel.disk-init-exec-joint-frames-native-saved.v1"
PINS = {
    "tests/disk_init_exec_joint_frames_native_reference_v1.py":
        (17014, "5d3084a1db6609bd8603b3363f175e9efff21cc939d00a0d0755951e0c237690"),
    "tools/run_disk_init_exec_joint_frames_native_v1.py":
        (21747, "d86988aa7979aa2188c174235e1b2ed596a8383e3c96e6b0b779748fbf414ea8"),
    "tests/test_disk_init_exec_joint_frames_native_reference_v1.py":
        (15030, "a98ddae2e3809db139adba9ddfb0549a4fdb0404b19e0c4a1fd9c101dc33a0ba"),
}
CATALOG = "validation/production-runtime-toolchains-v1-20261228/capsules.json"
CATALOG_SHA256 = "f0789525745fafd5c1977ff0b24886b6e8fd0da216f8e5a86a113422b865deeb"
READS = {}


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def same_json(actual, expected, label):
    require(canonical(actual) == canonical(expected), label)


def pairs(items):
    result = {}
    for key, value in items:
        require(type(key) is str and key not in result, ("duplicate or non-string JSON key", key))
        result[key] = value
    return result


def checked_json(raw):
    return json.loads(raw, object_pairs_hook=pairs,
                      parse_constant=lambda value: (_ for _ in ()).throw(AssertionError(("JSON constant", value))))


def relative(name):
    require(type(name) is str and name and "\\" not in name and "\0" not in name, "relative path")
    path = PurePosixPath(name)
    require(not path.is_absolute() and str(path) == name and
            all(piece not in ("", ".", "..") for piece in path.parts), ("safe relative path", name))
    return name


def read_file(path):
    path = Path(path)
    require(path.is_absolute() and path == path.resolve(strict=True), ("canonical file", str(path)))
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode), ("regular file", str(path)))
    raw = path.read_bytes()
    after = path.lstat()
    require((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_mode) ==
            (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_mode)
            and len(raw) == before.st_size, ("stable complete file read", str(path)))
    row = dict(path=str(path), bytes=len(raw), sha256=sha(raw), mode=stat.S_IMODE(before.st_mode))
    READS[str(path)] = row
    return raw, row


def identity(path):
    return read_file(path)[1]


def checked_file(path, expected, *, bind_path=True):
    raw, row = read_file(path)
    if bind_path and "path" in expected:
        require(expected["path"] == str(path), ("artifact path binding", str(path)))
    for key in ("bytes", "sha256", "mode"):
        if key in expected:
            require(type(expected[key]) is type(row[key]) and expected[key] == row[key],
                    ("artifact identity", str(path), key))
    return raw


def catalog_file(path, expected):
    """Catalog modes describe archive members, not the Git checkout transport.

    The original restorer read_regular checks source bytes/SHA. Native
    source_inputs separately binds the actual checkout mode; selected restored
    members below continue to require their manifest mode exactly.
    """
    return checked_file(path, {key: expected[key] for key in ("bytes", "sha256")},
                        bind_path=False)


def file_json(path, expected=None):
    return checked_json(read_file(path)[0] if expected is None else checked_file(path, expected))


def write_json(path, value):
    with Path(path).open("x") as stream:
        stream.write(json.dumps(value, indent=2, sort_keys=True, allow_nan=False) + "\n")


def tree_files(root):
    result = set()
    for directory, names, files in os.walk(root, followlinks=False):
        for name in names:
            path = Path(directory) / name
            require(stat.S_ISDIR(path.lstat().st_mode), ("real directory", str(path)))
        for name in files:
            path = Path(directory) / name
            require(stat.S_ISREG(path.lstat().st_mode), ("regular tree member", str(path)))
            result.add(path.relative_to(root).as_posix())
    return result


@contextmanager
def data_only():
    active, events = [True], []
    def audit(event, arguments):
        if active[0] and event in ("subprocess.Popen", "os.system", "os.exec",
                                  "os.posix_spawn", "os.posix_spawnp", "os.fork", "os.forkpty",
                                  "ctypes.dlopen", "ctypes.dlsym", "ctypes.call_function"):
            events.append(event)
            raise AssertionError("Saved verification prohibits execution: " + event)
    sys.addaudithook(audit)
    try:
        yield events
    finally:
        active[0] = False


def elf(raw):
    """Pure ELF64 reader using the original observer's section/symbol conventions."""
    require(len(raw) >= 64 and raw[:6] == b"\x7fELF\x02\x01", "ELF64 little-endian")
    require(struct.unpack_from("<H", raw, 18)[0] == 62, "x86-64 ELF")
    at = struct.unpack_from("<Q", raw, 40)[0]
    stride, count, names = struct.unpack_from("<HHH", raw, 58)
    require(stride == 64 and 0 < count <= 4096 and names < count and
            64 <= at <= len(raw) and count * stride <= len(raw) - at, "bounded ELF sections")
    headers = [struct.unpack_from("<IIQQQQIIQQ", raw, at + i * stride) for i in range(count)]
    def data(row):
        if row[1] == 8:
            return b""
        require(row[4] <= len(raw) and row[5] <= len(raw) - row[4], "bounded section payload")
        return raw[row[4]:row[4] + row[5]]
    names_raw = data(headers[names])
    def string(table, offset):
        require(0 <= offset < len(table), "bounded string offset")
        end = table.find(b"\0", offset)
        require(end >= offset, "terminated ELF string")
        return table[offset:end].decode()
    sections = {}
    for index, row in enumerate(headers):
        name = string(names_raw, row[0])
        require(name not in sections, ("duplicate section", name))
        sections[name] = dict(index=index, name=name, type=row[1], flags=row[2], address=row[3],
                              offset=row[4], size=row[5], link=row[6], info=row[7],
                              alignment=row[8], stride=row[9], data=data(row))
    require(".symtab" in sections and ".text" in sections, "complete static ELF tables")
    table = sections[".symtab"]
    require(table["link"] < count and table["size"] % 24 == 0, "symbol table shape")
    strings = data(headers[table["link"]])
    symbols, records = {}, []
    for at in range(0, table["size"], 24):
        name, info, other, section, value, size = struct.unpack_from("<IBBHQQ", table["data"], at)
        name = string(strings, name)
        row = dict(name=name, info=info, other=other, section=section, value=value, size=size)
        records.append(row)
        if name:
            symbols[name] = row
    return dict(sections=sections, symbols=symbols, records=records)


def abi_records(parsed):
    raw = parsed["sections"][".hia.abi"]["data"]
    require(len(raw) >= 32 and raw[:8] == b"HIALVW01" and
            struct.unpack_from("<Q", raw, 8)[0] == 1 and
            struct.unpack_from("<Q", raw, 24)[0] == 320, "view ABI header")
    count = struct.unpack_from("<Q", raw, 16)[0]
    require(len(raw) == 32 + count * 320, "complete ABI records")
    records = []
    for index in range(count):
        at = 32 + 320 * index
        kind, length, arity, result, effects = struct.unpack_from("<5Q", raw, at)
        require(arity <= 16 and 0 < length <= 128, "bounded ABI name/arity")
        parameters = list(struct.unpack_from("<" + "Q" * arity, raw, at + 40))
        records.append(dict(kind=kind, name=raw[at + 168:at + 168 + length].decode(),
                            parameters=parameters, result=result, effects=effects,
                            register_words=sum(2 if value in (6, 7) else 1 for value in parameters),
                            symbol=struct.unpack_from("<Q", raw, at + 296)[0],
                            calls=struct.unpack_from("<Q", raw, at + 304)[0],
                            contract=struct.unpack_from("<Q", raw, at + 312)[0]))
    return records


def bind_text(objects, linked):
    """Rebuild every original object text byte allowing only declared rel32 calls."""
    final = linked
    require(".rela.dyn" not in final["sections"] and ".rela.plt" not in final["sections"],
            "no subject dynamic relocation")
    require(not [row["name"] for row in final["records"] if row["section"] == 0 and row["name"]],
            "no undefined subject symbol")
    text = final["sections"][".text"]
    receipts = []
    for raw, original in objects:
        entry_name, entry = next((name, row) for name, row in original["symbols"].items()
                                 if row["info"] == 18 and row["section"] == 1)
        base = final["symbols"][entry_name]["value"] - entry["value"]
        expected = bytearray(original["sections"][".text"]["data"])
        reloc = original["sections"][".rela.text"]["data"]
        require(len(reloc) % 24 == 0, "complete rel32 relocation records")
        bindings = []
        for at in range(0, len(reloc), 24):
            offset, info, addend = struct.unpack_from("<QQq", reloc, at)
            require(info >> 32 < len(original["records"]), "bounded relocation symbol")
            target_name = original["records"][info >> 32]["name"]
            target = final["symbols"][target_name]["value"]
            require(1 <= offset <= len(expected) - 4 and info & 0xFFFFFFFF == 4 and
                    addend == -4 and expected[offset - 1] == 0xE8 and
                    expected[offset:offset + 4] == bytes(4), "only original call rel32 relocation")
            displacement = target + addend - (base + offset)
            require(-(1 << 31) <= displacement < 1 << 31, "signed rel32 displacement")
            struct.pack_into("<i", expected, offset, displacement)
            bindings.append(dict(offset=offset, symbol=target_name, displacement=displacement))
        start = base - text["address"]
        require(0 <= start <= len(text["data"]) and len(expected) <= len(text["data"]) - start,
                "object span within complete linked text")
        reference.compare_bytes("complete relocated object text", text["data"][start:start + len(expected)],
                                bytes(expected))
        receipts.append(dict(object_sha256=sha(raw),
                             original_text_sha256=sha(original["sections"][".text"]["data"]),
                             linked_text_sha256=sha(bytes(expected)),
                             only_declared_rel32_changed=True, relocations=bindings))
    return receipts


def verify_sources(run, report):
    require(report["source_root"] == str(ROOT), "original source-root identity")
    manifest = report["source_inputs"]
    require(type(manifest) is dict and manifest, "complete recorded source inventory")
    require(tree_files(run / "inputs") == set(manifest), "exact frozen source tree")
    for name, row in manifest.items():
        relative(name)
        checked_file(ROOT / name, row, bind_path=False)
        checked_file(run / "inputs" / name, row, bind_path=False)
    for name, (size, digest) in PINS.items():
        require(name in manifest and manifest[name]["bytes"] == size and
                manifest[name]["sha256"] == digest, ("original candidate pin", name))
    mandatory = {
        "src/disk_init_exec_joint_frames_v1.hepta", "src/pmm_multi_arena.hepta",
        "tools/author_disk_init_exec_joint_frames_v1.py", "compatibility/disk-init-exec-joint-frames-v1-abi.json",
        "tools/build_hia_linux_vfs_dispatch.py", "tools/build_hia_vfs_linked_io.py",
        "tools/hia_object_snapshot.py", "tools/hia_view_prelink24.py",
        "tests/hia_link_scalar_support.py", "tests/hia_link_views_support.py",
        "tests/test_hia_link_scalar.py", "tools/restore_hia_production_runtime_toolchains_v1.py", CATALOG,
    }
    require(mandatory <= set(manifest), "required original gate/observer/owner sources")
    import author_disk_init_exec_joint_frames_v1 as author
    owner, parent = author.generate()
    require(sha(owner) == native.OWNER_SHA256 and read_file(author.SOURCE)[0] == owner,
            "exact original authored owner")
    contract = file_json(author.ABI)
    same_json(contract, author.contract(owner, parent), "complete authored contract")
    provider = read_file(ROOT / "src/pmm_multi_arena.hepta")[0]
    require(sha(provider) == native.PMM_SHA256, "original PMM body")
    header, body = provider.split(b"\n", 1)
    require(header == b"hia-asm.v1 hepta.hia.program.v8 selfhost_elf", "original PMM header")
    adapted = (b"hia-asm.v1 hepta.hia.program.link-views.v1 selfhost_elf\n"
               b"exports(native_disk_init_pmm_pages)\n" +
               body.replace(b"fn pmm_multi_arena(", b"fn native_disk_init_pmm_pages(", 1))
    binding = dict(owner=identity(author.SOURCE), abi=identity(author.ABI),
                   provider=identity(ROOT / "src/pmm_multi_arena.hepta"),
                   provider_adapted_sha256=sha(adapted),
                   provider_body_preserved_except_public_definition=True,
                   parent_inverse=parent, contract=contract)
    same_json(report["source_binding"], binding, "complete source binding")
    return owner, adapted, dict(files=len(manifest), exact_frozen_tree=True,
                                all_recorded_sources_unchanged=True, authored_inverse_recomputed=True)


def verify_toolchains(report):
    """Read every restored file against the original pinned capsule manifests."""
    catalog_raw = checked_file(ROOT / CATALOG, dict(bytes=27458, sha256=CATALOG_SHA256), bind_path=False)
    catalog = checked_json(catalog_raw)
    require(catalog["schema"] == "heptakernel.production-runtime-toolchain-capsules.v1" and
            catalog["status"] == "INTEGRITY_VERIFIED", "original toolchain catalog")
    original_path = Path(report["toolchain_report"]["path"])
    original = file_json(original_path, report["toolchain_report"])
    tool_root = original_path.parent
    require(original_path.name == "report.json" and original["status"] == "PASS" and
            original["output"] == str(tool_root), "original successful restoration")
    require(original["compiler_invocations"] == original["subject_calls"] == original["guest_executions"] == 0,
            "original restoration was data-only")
    for name, row in catalog["validator_inputs"].items():
        catalog_file(ROOT / relative(name), row)
    members = {}
    for label, capsule in catalog["capsules"].items():
        catalog_file(ROOT / relative(capsule["archive"]["path"]), capsule["archive"])
        manifest_raw = catalog_file(ROOT / relative(capsule["manifest"]["path"]), capsule["manifest"])
        manifest = checked_json(manifest_raw)
        require(manifest["schema"] == capsule["manifest_schema"], "capsule manifest schema")
        rows = dict(manifest[capsule["members_field"]])
        embedded = capsule["embedded_manifest"]
        if embedded is not None:
            require(embedded not in rows, "unique embedded manifest")
            rows[relative(embedded)] = dict(bytes=len(manifest_raw), sha256=sha(manifest_raw), mode=0o644)
        require(len(rows) == capsule["member_count"] and
                sum(row["bytes"] for row in rows.values()) == capsule["payload_bytes"], "capsule totals")
        members[label] = rows
    selected, compilers, argv = {}, {}, []
    require(len(catalog["profile_order"]) == 13, "all original compiler profiles")
    for name in catalog["profile_order"]:
        profile = catalog["profiles"][name]
        prefix = profile["source_prefix"]
        all_rows = members[profile["capsule"]]
        names = (sorted(member for member in all_rows if member.startswith(prefix))
                 if profile["required_files"] is None
                 else [prefix + relative(member) for member in profile["required_files"]])
        require(len(names) == profile["files"] and sum(all_rows[member]["bytes"] for member in names) ==
                profile["payload_bytes"], ("profile inventory", name))
        for member in names:
            require(member.startswith(prefix), "profile member prefix")
            target = relative(profile["output_directory"] + "/" + member[len(prefix):])
            require(target not in selected, "unique selected toolchain member")
            selected[target] = all_rows[member]
        directory = tool_root / relative(profile["output_directory"])
        compiler = directory / relative(profile["compiler"])
        observed = identity(compiler)
        require(observed["sha256"] == profile["compiler_sha256"], ("pinned compiler", name))
        compilers[name] = dict(path=str(compiler), directory=str(directory), bytes=observed["bytes"],
                               sha256=observed["sha256"], mode=observed["mode"],
                               classification=profile["classification"])
        argv.extend((profile["runtime_flag"], str(compiler if name == "core" else directory)))
    require(len(selected) == 3422 and tree_files(tool_root) == set(selected) | {"report.json"},
            "complete restored compiler tree")
    for name, row in selected.items():
        checked_file(tool_root / name, row, bind_path=False)
    same_json(original["compilers"], compilers, "original compiler receipts")
    same_json(original["runtime_builder_argv"], argv, "original compiler profile mapping")
    current = report["toolchain_restoration"]
    require(current["status"] == "RESTORED_READBACK_PASS" and current["restored_files"] == 3422 and
            current["profiles"] == 13, "native run used complete restored qualification")
    same_json(current["compilers"], compilers, "native run's exact compiler identities")
    same_json(current["runtime_builder_argv"], argv, "native run's compiler mapping")
    require(current["compiler_invocations"] == current["subject_calls"] == current["guest_executions"] == 0,
            "restoration receipt scope")
    same_json(native.tool_identities(), report["tools"], "Python/ld/nm identities")
    for row in report["tools"].values():
        checked_file(Path(row["path"]), row)
    return compilers, dict(restored_files=len(selected), profiles=len(compilers),
                           original_qualification_receipts_preserved=True,
                           qualification_validators_rerun=False, all_pinned_file_identities_verified=True)


def verify_build(run, report, sources, compilers):
    object_rows, parsed_rows, raw_rows = [], [], []
    expected_abi = {
        "owner": [
            [reference.EXPORTS["reserve"], 2, [6, 7, 7], 1, 14, 6, 0, 1],
            [reference.EXPORTS["abort"], 2, [6, 7, 7], 1, 14, 6, 0, 1],
            [reference.EXPORTS["handoff"], 2, [6, 6, 7], 1, 14, 6, 0, 1],
            ["native_disk_init_pmm_pages", 1, [6, 7, 7], 3, 14, 6, 1, 1]],
        "pages": [["native_disk_init_pmm_pages", 2, [6, 7, 7], 3, 14, 6, 0, 1]],
    }
    fields = ("name", "kind", "parameters", "result", "effects", "register_words", "calls", "contract")
    for role, profile, source in zip(("owner", "pages"), ("disjoint", "views"), sources, strict=True):
        row = report["objects"][role]
        directory = run / ("compile-" + role)
        path = directory / (role + ".o")
        require(row["path"] == str(path) and row["profile"] == profile and
                row["compiler_path"] == compilers[profile]["path"] and
                row["compiler_sha256"] == compilers[profile]["sha256"] and
                row["empty_PATH_identical_compiles"] == 2, ("original object compilation", role))
        same_json(row["compiler_argv"], [compilers[profile]["path"]], "compiler argv")
        same_json(row["compiler_environment"], {"PATH": ""}, "compiler environment")
        raw = read_file(path)[0]
        require(sha(raw) == row["object_sha256"] and sha(source) == row["source_sha256"], "source/object hash")
        reference.compare_bytes("exact compiled source", read_file(directory / (role + ".hepta"))[0], source)
        for index in range(2):
            reference.compare_bytes("both native compiler outputs",
                                    read_file(directory / (role + f".compile-{index}.stdout"))[0], raw)
            read_file(directory / (role + f".compile-{index}.stderr"))
        parsed = elf(raw)
        text = parsed["sections"][".text"]["data"]
        require(sha(text) == row["text_sha256"] and len(text) == row["text_bytes"], "original object text")
        abi = abi_records(parsed)
        same_json(abi, row["abi"], "compile ABI records")
        same_json(abi, report["object_abi"][role], "observed ABI records")
        same_json(sorted([[record[field] for field in fields] for record in abi]),
                  sorted(expected_abi[role]), "complete two-object ABI")
        raw_rows.append(raw)
        parsed_rows.append((raw, parsed))
        object_rows.append(row)
    admission = run / "native-admission"
    bundle = bytearray(b"HIALVS01" + struct.pack("<Q", 2))
    offset = 48
    for raw in raw_rows:
        bundle.extend(struct.pack("<QQ", offset, len(raw)))
        offset += len(raw)
    bundle = bytes(bundle) + b"".join(raw_rows)
    reference.compare_bytes("original sealed native bundle", read_file(admission / "bundle.bin")[0], bundle)
    saved = report["native_admission"]
    gate = saved["prelink"]
    answer, workspace = read_file(admission / "gate-output.bin")[0], read_file(admission / "gate-workspace.bin")[0]
    require(len(answer) == 256 and len(workspace) == 65536 and answer[:8] == b"HIALVO01" and
            struct.unpack_from("<3Q", answer, 8) == (2, 5, 1) and answer[48:] == bytes(208),
            "complete original native gate answer")
    order = list(struct.unpack_from("<2Q", answer, 32))
    require(sorted(order) == [0, 1] and gate["code"] == 0 and
            (gate["objects"], gate["records"], gate["relocations"]) == (2, 5, 1), "native gate success")
    same_json(gate["order"], order, "gate order")
    require(gate["input_sha256"] == sha(bundle) and gate["output_sha256"] == sha(answer) and
            gate["workspace_sha256"] == sha(workspace), "all gate binary identities")
    same_json(gate["admitted_object_sha256"], [sha(raw) for raw in raw_rows], "sealed objects")
    require(gate["immutable_link_inputs"] is True and gate["complete_readonly_input_unchanged"] is True and
            gate["object_capacity"] == 24 and gate["output_bytes"] == 256 and
            type(gate["linux_memfd_seals"]) is int and gate["linux_memfd_seals"] == 15 and
            gate["selected_by_object_count"] is True, "original gate scope and all four Linux memfd seals")
    lock_path = ROOT / "compatibility/hia-view-prelink24-lock.json"
    lock_raw = read_file(lock_path)[0]
    lock = checked_json(lock_raw)
    for name, digest in lock["preserved_inputs"].items():
        require(sha(read_file(ROOT / relative(name))[0]) == digest, "preserved native gate source")
    gate_source = read_file(ROOT / relative(lock["source"]))[0]
    reference.compare_bytes("compiled pinned gate source", read_file(admission / "gate.hepta")[0], gate_source)
    gate_raw = read_file(admission / "gate.o")[0]
    reference.compare_bytes("gate compiler stdout", read_file(admission / "gate.stdout")[0], gate_raw)
    read_file(admission / "gate.stderr")
    gate_obj, gate_shared = elf(gate_raw), elf(read_file(admission / "gate.so")[0])
    original_gate_text = gate_obj["sections"][".text"]["data"]
    reference.compare_bytes("full linked gate text", gate_shared["sections"][".text"]["data"], original_gate_text)
    require(sha(gate_source) == lock["source_sha256"] and sha(gate_raw) == lock["object_sha256"] and
            sha(original_gate_text) == lock["text_sha256"] and
            compilers["core"]["sha256"] == lock["compiler_sha256"], "complete locked native gate identity")
    expected_gate = dict(source_sha256=sha(gate_source), object_sha256=sha(gate_raw),
                         loaded_complete_text_sha256=sha(original_gate_text), loaded_complete_text_unchanged=True,
                         compiler_sha256=compilers["core"]["sha256"], undefined_symbols=[],
                         profile=lock["profile"], lock_sha256=sha(lock_raw), object_capacity=24,
                         abi_record_capacity=1024, output_bytes=256, workspace_bytes=65536,
                         original_16_object_gate_and_locks_unchanged=True)
    same_json(gate["native_gate"], expected_gate, "original native gate receipt")
    require(gate["profile"] == lock["profile"], "original selected native gate profile")
    linked = saved["linked"]
    shared_path = admission / "linked" / (reference.EXPORTS["reserve"] + ".so")
    require(linked["path"] == str(shared_path), "subject linked path")
    shared_raw, shared_id = read_file(shared_path)
    require(sha(shared_raw) == linked["shared_sha256"], "whole subject library identity")
    parsed = elf(shared_raw)
    bindings = bind_text(parsed_rows, parsed)
    same_json(bindings, linked["bindings"], "complete original relocated-text bindings")
    require(linked["complete_loaded_text_unchanged"] is True and
            linked["admitted_objects_match_linked_objects"] is True and linked["ctypes_result_bits"] == 64 and
            linked["native_observations"] == [] and linked["undefined_symbols"] == [],
            "original admission did not substitute a subject call")
    loaded = dict(shared=shared_id, text_bytes=parsed["sections"][".text"]["size"],
                  complete_text_sha256=sha(parsed["sections"][".text"]["data"]),
                  result_bits=64, parameter_words=6, complete_loaded_text_checked=True)
    same_json(report["loaded_image"], loaded, "saved complete linked-image identity")
    allowed_tools = {row["path"] for row in compilers.values()} | {report["tools"][name]["path"] for name in ("ld", "nm")}
    commands = report["commands"]
    require(commands, "actual original command receipts")
    compiler_counts = {}
    for command in commands:
        executable = command["executable"]
        resolved = (Path(executable).resolve() if Path(executable).is_absolute()
                    else Path(shutil.which(executable) or "/nonexistent").resolve())
        require(str(resolved) in allowed_tools and command["argv"], "admitted command executable")
        if str(resolved) in {row["path"] for row in compilers.values()}:
            same_json(command["argv"], [str(resolved)], "original stdin compiler invocation")
            require(command["environment_sha256"] == sha(canonical([["PATH", ""]]).encode()),
                    "empty-PATH compiler invocation")
            compiler_counts[str(resolved)] = compiler_counts.get(str(resolved), 0) + 1
    require(compiler_counts == {compilers["disjoint"]["path"]: 2, compilers["views"]["path"]: 2,
                                compilers["core"]["path"]: 1}, "exact original compiler call counts")
    return dict(objects=2, abi_records=5, rel32_calls=1, original_native_gate_receipt_verified=True,
                original_sealed_objects_verified=True, full_original_object_text_relocated_again=True,
                whole_saved_shared_object_unchanged=True, current_loaded_memory_observed=False,
                linked_text_bytes=parsed["sections"][".text"]["size"], command_receipts=len(commands))


def memory_receipts(before, after, action):
    rows = []
    for index, (old, new) in enumerate(zip(before, after, strict=True)):
        require(len(old) == len(new), "memory receipt extents")
        size = ((len(old) + 64 + 4095) // 4096) * 4096
        prefix = bytes([0xA5 + index * 11]) * (size - len(old))
        initial, observed = prefix + old, prefix + new
        rows.append(dict(logical_bytes=len(old), mapped_bytes=size,
                         readonly_mapping=index == 0 or (index == 1 and action == "handoff"),
                         initial_complete_mapping_sha256=sha(initial),
                         observed_complete_mapping_sha256=sha(observed),
                         expected_complete_mapping_sha256=sha(observed), complete_mapping_matches=True,
                         canaries_unchanged=True, exact_logical_end_has_prot_none_page=True))
    return rows


class SemanticFailure(AssertionError):
    """Artifact identities passed, but complete independent bytes/status did not."""


def inspect_case(row, directory, summary):
    expected_files = {"receipt.json", "metadata.expected.bin"} | {
        role + "." + direction + ".bin" for role in ("pool", "metadata", "work")
        for direction in ("before", "after")} | {f"work-{at}.expected.bin" for at, _ in row.work_regions}
    require(tree_files(directory) == expected_files, ("exact case inventory", row.name))
    receipt = file_json(directory / "receipt.json", summary["receipt"])
    require(receipt["name"] == summary["name"] == row.name and receipt["group"] == summary["group"] == row.group and
            receipt["action"] == summary["action"] == row.action and
            receipt["export"] == reference.EXPORTS[row.action] and
            receipt["status"] == summary["status"] == "PASS" and receipt["subject_call_started"] is True and
            receipt["subject_call_returned"] is True and receipt["continues_previous"] is row.continues_previous,
            ("original completed case receipt", row.name))
    same_json(receipt["expected"], reference.describe(row), "independent complete case descriptor")
    before = tuple(checked_file(directory / (role + ".before.bin"), receipt["before"][index])
                   for index, role in enumerate(("pool", "metadata", "work")))
    after = tuple(checked_file(directory / (role + ".after.bin"), receipt["after"][index])
                  for index, role in enumerate(("pool", "metadata", "work")))
    require(len(receipt["before"]) == len(receipt["after"]) == 3, "all root identities")
    for observed, expected in zip(before, row.roots, strict=True):
        reference.compare_bytes("complete independently specified input root", observed, expected)
    reference.compare_bytes("independent metadata expectation", read_file(directory / "metadata.expected.bin")[0],
                            row.metadata_after)
    for offset, raw in row.work_regions:
        reference.compare_bytes("independent work expectation", read_file(directory / f"work-{offset}.expected.bin")[0], raw)
    same_json(receipt["memory"], memory_receipts(before, after, row.action), "complete saved mapping identities")
    require(receipt["observed_receipt_hex"] == after[2][:256].hex(), "full observed receipt bytes")
    require(type(summary["actual_status"]) is int and
            type(receipt["actual_status"]) is int and summary["actual_status"] == receipt["actual_status"],
            "original u64 observation envelope")
    try:
        checks = reference.check(row, receipt["actual_status"], after)
    except AssertionError as error:
        raise SemanticFailure(str(error)) from error
    same_json(receipt["checks"], checks, "recomputed complete byte checks")
    return after, receipt


CONTROL_SPECS = (
    ("handoff-stage", "lifecycle-occupied-six-handoff"),
    ("shadow-frame-selection", "lifecycle-eight-arenas-reserve"),
    ("arena-index", "lifecycle-eight-arenas-reserve"),
    ("abort-no-restore", "lifecycle-occupied-six-abort"),
    ("abort-before-snapshot", "lifecycle-occupied-six-abort"),
    ("high32-status", "lifecycle-occupied-six-abort-owned"),
    ("pool-tail", "lifecycle-occupied-six-reserve"),
    ("terminal-refusal", "lifecycle-occupied-six-handoff-owned"),
    ("terminal-metadata-change", "lifecycle-occupied-six-reserve-owned"),
)


def mutate_control(name, after, status, before):
    values = list(after)
    if name == "handoff-stage":
        values[2] = reference.changed_word(values[2], 96, 1)
    elif name == "shadow-frame-selection":
        values[2] = reference.changed_word(values[2], 184, reference.word(values[2], 128))
    elif name == "arena-index":
        values[2] = reference.changed_word(values[2], 248, 0)
    elif name == "abort-no-restore":
        values[1] = before[1]
    elif name == "abort-before-snapshot":
        values[2] = reference.flipped(values[2], reference.BEFORE + 4095)
    elif name == "high32-status":
        status &= 0xFFFFFFFF
    elif name == "pool-tail":
        values[0] = reference.flipped(values[0], len(values[0]) - 1)
    elif name == "terminal-refusal":
        status = 0
    elif name == "terminal-metadata-change":
        values[1] = reference.flipped(values[1], 4095)
    else:
        raise AssertionError(("unknown semantic control", name))
    require(tuple(values) != tuple(after) or status != reference.neg(16), "effective control")
    return tuple(values), status


def prepare_control(name, row, source, summary, destination):
    """Copy a case, mutate semantics, then refresh every affected identity."""
    destination.mkdir(parents=True, exist_ok=False)
    for file in source.iterdir():
        require(file.is_file() and not file.is_symlink(), "regular source case member")
        raw, old = read_file(file)
        target = destination / file.name
        with target.open("xb") as stream:
            stream.write(raw)
        target.chmod(old["mode"])
    receipt = file_json(destination / "receipt.json")
    before = tuple(read_file(destination / (role + ".before.bin"))[0] for role in ("pool", "metadata", "work"))
    after = tuple(read_file(destination / (role + ".after.bin"))[0] for role in ("pool", "metadata", "work"))
    changed, status = mutate_control(name, after, receipt["actual_status"], before)
    for role, raw in zip(("pool", "metadata", "work"), changed, strict=True):
        (destination / (role + ".after.bin")).write_bytes(raw)
    receipt["before"] = [identity(destination / (role + ".before.bin")) for role in ("pool", "metadata", "work")]
    receipt["after"] = [identity(destination / (role + ".after.bin")) for role in ("pool", "metadata", "work")]
    receipt["memory"] = memory_receipts(before, changed, row.action)
    receipt["observed_receipt_hex"] = changed[2][:256].hex()
    receipt["actual_status"] = status
    (destination / "receipt.json").write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    envelope = copy.deepcopy(summary)
    envelope["actual_status"] = status
    envelope["receipt"] = identity(destination / "receipt.json")
    write_json(destination.parent / (name + ".envelope.json"), envelope)
    return envelope


def run_controls(output, cases):
    outcomes = []
    for name, selected in CONTROL_SPECS:
        row, source, summary = cases[selected]
        destination = output / "controls" / name / "case"
        envelope = prepare_control(name, row, source, summary, destination)
        try:
            inspect_case(row, destination, envelope)
        except SemanticFailure as error:
            outcomes.append(dict(name=name, case=selected, status="REFUSED",
                                 reason=str(error), all_artifact_identity_checks_passed=True,
                                 identities_refreshed_after_mutation=True,
                                 rejection_stage="independent_complete_byte_semantics"))
        else:
            raise AssertionError(("semantic corruption accepted", name))
    return outcomes


def verify(report_path, output, controls=True):
    run = report_path.parent
    report = file_json(report_path)
    original_identity = identity(report_path)
    rows, plan = native.reference_plan()
    same_json(file_json(run / "reference-plan.json"), plan, "complete independent 373-case plan")
    require(report["schema"] == native.SCHEMA and report["status"] == "PASS" and report["phase"] == "complete" and
            report["output"] == str(run) and report["component_native_qualified"] is True and
            report["actual_subject_calls"] == len(rows) == 373 and len(report["cases"]) == len(rows),
            "complete successful original native campaign")
    require(report["runtime_qualified"] is False and report["default_runtime_adopted"] is False and
            report["full_linux_acceptance"] == "HOLD" and report["guest_executions"] == 0 and
            report["complete_inputs_and_tools_unchanged"] is True and
            report["complete_loaded_text_unchanged_through_all_calls"] is True, "original scope and readback")
    same_json(report["plan_summary"], plan["summary"], "original planned matrix")
    require(report["expected_successes"] == 28 and report["expected_refusals"] == 345, "original completed matrix totals")
    for key in ("physical_frame_access", "live_page_table_publication", "firmware_provenance_established",
                "global_copy_revocation_claimed", "provider_fault_injection_used", "write_order_observed",
                "zero_payload_reads_proved", "private_scratch_complete_semantics_claimed",
                "complete_graph_kernel_stack_qualified"):
        require(report[key] is False, ("original component scope", key))
    same_json(file_json(run / "current-case.json"),
              dict(status="COMPLETE", actual_subject_calls=373), "original terminal marker")
    owner, pages, sources = verify_sources(run, report)
    compilers, toolchains = verify_toolchains(report)
    build = verify_build(run, report, (owner, pages), compilers)
    previous, cases, replayed = None, {}, []
    require(tree_files(run / "cases") == {
        row.name + "/" + name for row in rows for name in
        ({"receipt.json", "metadata.expected.bin"} |
         {role + "." + direction + ".bin" for role in ("pool", "metadata", "work") for direction in ("before", "after")} |
         {f"work-{offset}.expected.bin" for offset, _ in row.work_regions})}, "all original case files present exactly")
    for index, (template, summary) in enumerate(zip(rows, report["cases"], strict=True)):
        require(summary["index"] == index, "complete ordered case list")
        row = reference.resolve_inputs(template, previous)
        directory = run / "cases" / row.name
        previous, receipt = inspect_case(row, directory, summary)
        cases[row.name] = row, directory, summary
        replayed.append(dict(index=index, name=row.name, action=row.action, status="PASS",
                             actual_status=receipt["actual_status"]))
    result = dict(schema=SCHEMA, status="FAIL", output=str(output), native_report=original_identity,
                  source_binding=sources, toolchain_identity=toolchains, static_binary_binding=build,
                  replayed_calls=len(replayed), replayed_successes=sum(row["actual_status"] == 0 for row in replayed),
                  replayed_refusals=sum(row["actual_status"] != 0 for row in replayed),
                  cases=replayed, semantic_controls=[], new_compiler_invocations=0, new_native_subject_calls=0,
                  new_guest_executions=0, current_loaded_memory_observed=False,
                  original_loaded_memory_observation_preserved=True, full_linux_acceptance="HOLD",
                  runtime_qualified=False, default_runtime_adopted=False)
    if controls:
        result["semantic_controls"] = run_controls(output, cases)
    # Keep every source and input read stable, including independent control copies.
    frozen = dict(READS)
    for path, expected in frozen.items():
        require(identity(Path(path)) == expected, ("saved verification input changed", path))
    require(identity(report_path) == original_identity, "original native report unchanged")
    result.update(status="SAVED_PASS", complete_original_readback=True,
                  all_read_artifacts_unchanged=True, checked_files=len(frozen),
                  controls_run=len(result["semantic_controls"]))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--native-report", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--without-controls", action="store_true")
    args = parser.parse_args()
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,
            "use python3 -I -S -B")
    require(args.native_report.is_absolute() and args.native_report == args.native_report.resolve(strict=True),
            "canonical original native report")
    require(args.output.is_absolute() and not args.output.exists(), "fresh absolute saved output")
    output = args.output.resolve()
    require(ROOT not in output.parents and args.native_report.parent not in output.parents,
            "separate saved output outside checkout/native evidence")
    output.mkdir(parents=True)
    report = dict(schema=SCHEMA, status="FAIL", output=str(output),
                  new_compiler_invocations=0, new_native_subject_calls=0, new_guest_executions=0)
    try:
        with data_only() as events:
            report = verify(args.native_report, output, not args.without_controls)
            require(not events, "no prohibited saved execution")
            report["prohibited_execution_events"] = events
    except BaseException as error:
        report["error"] = repr(error)
        raise
    finally:
        write_json(output / "report.json", report)
    print(json.dumps({key: report[key] for key in ("schema", "status", "output", "replayed_calls",
                      "replayed_successes", "replayed_refusals", "controls_run",
                      "new_compiler_invocations", "new_native_subject_calls", "new_guest_executions")}))


if __name__ == "__main__":
    main()
