#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind a native restore-frame handoff around the complete frozen v4 terminal."""
from __future__ import annotations
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
MODULES = {}
SCHEMA = "heptakernel.owner-terminal-restore-build.v5"


def require(value, message):
    if not value:
        raise ValueError(message)


def exact_module(name, path):
    path = Path(path).resolve()
    spec = importlib.util.spec_from_file_location(name, path)
    require(spec is not None and spec.loader is not None, "Cannot load assigned module")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    require(Path(module.__file__).resolve() == path, "Assigned module role changed")
    return module


def configure(repository=ROOT, support_root=None):
    repository = Path(repository).resolve()
    support_root = Path(support_root or repository).resolve()
    sys.path[:0] = [str(repository / "tools"), str(repository / "tests"),
                    str(support_root / "tools"), str(support_root / "tests")]
    roles = {
        "normalize_x86_owner_current_frame_v1": repository / "tools/normalize_x86_owner_current_frame_v1.py",
        "admit_x86_owner_current_frame_v1": repository / "tools/admit_x86_owner_current_frame_v1.py",
        "bootstrap_hia_kernel": repository / "tools/bootstrap_hia_kernel.py",
        "build_x86_owner_current_frame_v1": repository / "tools/build_x86_owner_current_frame_v1.py",
        "virtio_blk_legacy_support": repository / "tests/virtio_blk_legacy_support.py",
        "runtime103_qmp_binding": repository / "tools/runtime103_qmp_binding.py",
        "x86_owner_current_frame_guest_evidence": support_root / "tools/x86_owner_current_frame_guest_evidence.py",
        "owner_qemu_runtime": support_root / "tools/owner_qemu_runtime.py",
        "verify_owner_qemu_runtime_roles": support_root / "tools/verify_owner_qemu_runtime_roles.py",
        "bootstrap_hia_kernel_rf": repository / "tools/bootstrap_hia_kernel_rf.py",
        "test_x86_owner_current_frame_qemu": support_root / "tests/test_x86_owner_current_frame_qemu.py",
        "build_x86_owner_terminal_quiet_v1": repository / "tools/build_x86_owner_terminal_quiet_v1.py",
        "build_x86_owner_terminal_release_v2": repository / "tools/build_x86_owner_terminal_release_v2.py",
        "build_x86_owner_terminal_teardown_v3": repository / "tools/build_x86_owner_terminal_teardown_v3.py",
        "build_x86_owner_terminal_teardown_v4": repository / "tools/build_x86_owner_terminal_teardown_v4.py",
        "x86_owner_terminal_teardown_evidence_v3": repository / "tools/x86_owner_terminal_teardown_evidence_v3.py",
        "x86_owner_terminal_release_evidence_v2": repository / "tools/x86_owner_terminal_release_evidence_v2.py",
        "x86_owner_terminal_evidence": repository / "tools/x86_owner_terminal_evidence.py",
        "x86_owner_terminal_teardown_evidence_v4": repository / "tools/x86_owner_terminal_teardown_evidence_v4.py",
        "x86_owner_terminal_restore_source_v5": repository / "tools/x86_owner_terminal_restore_source_v5.py",
        "x86_owner_terminal_restore_evidence_v5": repository / "tools/x86_owner_terminal_restore_evidence_v5.py"}
    MODULES.clear()
    for name, path in roles.items():
        MODULES[name] = exact_module(name, path)
    MODULES["test_x86_owner_current_frame_qemu"].load(repository)
    require(all(Path(sys.modules[n].__file__).resolve() == p for n, p in roles.items()),
            "Nested import changed an assigned terminal dependency")
    return {n: str(p) for n, p in roles.items()}


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest())


def read(row):
    require(type(row) is dict and set(row) == {"path", "bytes", "sha256"},
            "Terminal artifact receipt shape differs")
    path = Path(row["path"]).resolve()
    raw = path.read_bytes()
    require(dict(path=str(path), bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest()) == row,
            "Terminal artifact identity changed")
    return raw


def write(path, value):
    Path(path).write_text(json.dumps(value, sort_keys=True, indent=2, allow_nan=False) + "\n")


def sources(repository):
    repository = Path(repository)
    source = MODULES["x86_owner_terminal_restore_source_v5"]
    paths = {Path(__file__).resolve(), *(Path(m.__file__).resolve() for m in MODULES.values()),
             repository / source.PARENT, repository / source.CANDIDATE,
             repository / "tests/fixtures/x86_apic_one_shot_timer.ld",
             repository / "compatibility/x86-owner-current-frame-caller-v1-abi.json",
             repository / "compatibility/hia-kernel-toolchain-lock.json",
             repository / "compatibility/hia-kernel-rf-toolchain-lock.json",
             repository / "src/x86_owner_terminal_quiet_v1.hepta",
             repository / "src/x86_owner_terminal_release_v2.hepta",
             repository / "src/x86_owner_terminal_teardown_v3.hepta",
             repository / "src/x86_owner_terminal_teardown_v4.hepta"}
    paths.update(repository / r[0] for r in MODULES["test_x86_owner_current_frame_qemu"].PROVIDERS.values())
    return {str(p): identity(p) for p in sorted(paths)}


def bytes_at(image, address, count):
    rows = [r for r in image["sections"].values() if r["type"] != 8 and r["flags"] & 2 and
            r["address"] <= address and address + count <= r["address"] + r["size"]]
    require(len(rows) == 1, "Linked byte span has no unique allocated section")
    row = rows[0]
    return row["data"][address - row["address"]:address - row["address"] + count]


def bind_observer(raw, images):
    elf = MODULES["virtio_blk_legacy_support"].elf
    obj = elf(raw)
    require((obj["bits"], obj["kind"], obj["machine"]) == (64, 1, 62), "Terminal caller is not ELF64")
    anchors = {".multiboot": ".multiboot", ".rodata": ".rodata", ".bss": ".bss",
               ".text.boot": "_start", ".text.owner_terminal": "owner_terminal_task0",
               ".bss.owner_terminal": "owner_terminal_control_stack"}
    allocated = {n: s for n, s in obj["sections"].items() if s["flags"] & 2 and s["size"]}
    require(set(allocated) == set(anchors), "Terminal caller allocated section universe differs")
    indexed = {s["index"]: s for s in obj["sections"].values()}
    table = obj["sections"][".symtab"]
    strings = indexed[table["link"]]["data"]
    require(table["stride"] == 24, "Terminal caller symbol stride differs")
    symbols = []
    for off in range(0, table["size"], 24):
        n, info, other, section, value, size = struct.unpack_from("<IBBHQQ", table["data"], off)
        symbols.append((strings[n:].split(b"\0", 1)[0].decode(), section, value))
    receipts = []
    for image in images:
        bases = {name: image["sections"][anchor]["address"] if anchor.startswith(".") else
                 image["symbols"][anchor]["value"] for name, anchor in anchors.items()}
        resolved = []
        for name, section, value in symbols:
            if section == 0:
                address = image["symbols"][name]["value"] if name else 0
            elif section == 0xfff1:
                address = value
            elif indexed[section]["name"] in bases:
                address = bases[indexed[section]["name"]] + value
            else:
                require(not name and value == 0, "Unmodeled terminal caller symbol section")
                address = 0
            if name:
                require(image["symbols"][name]["value"] == address, "Terminal caller symbol differs: " + name)
            resolved.append(address)
        for name, section in allocated.items():
            if section["type"] == 8:
                require(section["flags"] == 3, "Terminal BSS is not ordinary writable storage")
                continue
            patched = bytearray(section["data"])
            count = 0
            for reloc in obj["sections"].values():
                if reloc["type"] not in (4, 9) or not reloc["size"]:
                    continue
                require(reloc["type"] == 4 and reloc["stride"] == 24, "Unsupported terminal relocation table")
                if reloc["info"] != section["index"]:
                    continue
                require(reloc["link"] == table["index"], "Terminal relocation symbol table differs")
                for off in range(0, reloc["size"], 24):
                    at, info, addend = struct.unpack_from("<QQq", reloc["data"], off)
                    kind, index = info & 0xffffffff, info >> 32
                    require(kind in (1, 2, 4, 10, 11) and index < len(resolved), "Unsupported caller relocation")
                    if kind == 4:
                        entry = image["symbols"].get(symbols[index][0])
                        source_section = symbols[index][1]
                        require(entry is not None and
                                entry["section"] == image["sections"][".text"]["index"] and
                                ((source_section == 0 and entry["info"] == 18) or
                                 (source_section in indexed and indexed[source_section]["flags"] & 4)),
                                "Terminal PLT32 does not bind native or caller text")
                    width = 8 if kind == 1 else 4
                    value = resolved[index] + addend - (bases[name] + at if kind in (2, 4) else 0)
                    require(at + width <= len(patched), "Terminal relocation lies outside its section")
                    patched[at:at + width] = value.to_bytes(width, "little", signed=kind in (2, 4, 11))
                    count += 1
            require(bytes_at(image, bases[name], len(patched)) == patched, "Whole relocated terminal caller differs")
            if image["bits"] == 64:
                receipts.append(dict(section=name, address=bases[name], bytes=len(patched), relocations=count,
                                     sha256=hashlib.sha256(patched).hexdigest()))
    return receipts


def native_layout(image, decoded, native):
    """Bind real wrapper/private-body calls without relying on source labels."""
    names = {"lease": "hia_owner_lease_step", "quiet": "hia_owner_terminal_quiet",
             "release": "hia_owner_terminal_release",
             "quiesce": "hia_owner_terminal_quiesce_v3", "detach_v3": "hia_owner_terminal_detach_v3",
             "detach": "hia_owner_terminal_detach_idtr_v4"}
    first_wrapper = min(row["address"] for row in native["exports"].values())
    wrappers = {}
    for role, name in names.items():
        exported = native["exports"][name]
        start, size = exported["address"], exported["bytes"]
        raw = bytes_at(image, start, size)
        require(raw[:7] == b"\x55\x48\x89\xe5\x48\x81\xec", "Native wrapper prologue differs")
        frame = int.from_bytes(raw[7:11], "little")
        calls = [(at, code) for at, (code, op, operand) in decoded.items()
                 if start <= at < start + size and op in ("call", "callq")]
        require(len(calls) == 1 and len(calls[0][1]) == 5 and calls[0][1][0] == 0xe8,
                "Native wrapper has no unique direct private call")
        at, code = calls[0]
        target = at + 5 + int.from_bytes(code[1:], "little", signed=True)
        require(native["address"] <= target < first_wrapper and 0 < frame < 65536,
                "Native wrapper body or stack frame leaves its object")
        body = bytes_at(image, target, 11)
        require(body[:7] == b"\x55\x48\x89\xe5\x48\x81\xec", "Native private body prologue differs")
        body_frame = int.from_bytes(body[7:11], "little")
        require(0 < body_frame < 65536, "Native private frame exceeds terminal storage")
        wrappers[role] = dict(symbol=name, entry=start, bytes=size, frame_bytes=frame,
            call=at, return_address=at + 5, body=target, body_frame_bytes=body_frame, call_hex=code.hex())
    start = wrappers["release"]["body"]
    calls = [(at, code) for at, (code, op, operand) in decoded.items()
             if start <= at < wrappers["quiesce"]["body"] and op in ("call", "callq")]
    require(len(calls) == 2 and all(len(code) == 5 and code[0] == 0xe8 for _, code in calls),
            "Integrated body must have exactly two direct native calls")
    targets = {at + 5 + int.from_bytes(code[1:], "little", signed=True): (at, code) for at, code in calls}
    require(set(targets) == {wrappers["quiet"]["body"], wrappers["lease"]["body"]},
            "Integrated body selected another private function")
    quiet_at, quiet_raw = targets[wrappers["quiet"]["body"]]
    lease_at, lease_raw = targets[wrappers["lease"]["body"]]
    require(quiet_at < lease_at, "Integrated native quiet call does not precede lease call")
    require(wrappers["quiesce"]["body"] == native["address"] + 96418 and
            wrappers["quiesce"]["body"] < wrappers["detach_v3"]["body"] < first_wrapper,
            "Teardown functions do not follow the complete frozen v2 internal core")
    detach_calls = []
    for at, (code, op, operand) in sorted(decoded.items()):
        if not (wrappers["detach_v3"]["body"] <= at < first_wrapper and op in ("call", "callq")):
            continue
        require(len(code) == 5 and code[0] == 0xe8, "Teardown private call is not direct")
        target = at + 5 + int.from_bytes(code[1:], "little", signed=True)
        if target == wrappers["quiet"]["body"]:
            detach_calls.append(dict(address=at, return_address=at + 5, target=target, hex=code.hex()))
    require(len(detach_calls) == 3, "Native detach quiet-call inventory differs")
    new_points = {"quiesce-body-enter": wrappers["quiesce"]["body"],
                  "detach-body-enter": wrappers["detach_v3"]["body"]}
    new_points.update({"detach-quiet-return-%d" % (i + 1): row["return_address"]
                       for i, row in enumerate(detach_calls)})
    start = wrappers["detach"]["body"]
    require(start == native["address"] + 110571, "Native IDTR entry does not follow the complete v3 core")
    added_calls = []
    for at, (code, op, operand) in sorted(decoded.items()):
        if start <= at < first_wrapper and op in ("call", "callq"):
            require(len(code) == 5 and code[0] == 0xe8, "Native IDTR call is not direct")
            target = at + 5 + int.from_bytes(code[1:], "little", signed=True)
            added_calls.append(dict(address=at, return_address=at + 5, target=target, hex=code.hex()))
    probes = {row["target"] for row in added_calls if start < row["target"] < first_wrapper}
    require(len(probes) == 1, "Native IDTR private admission body is not unique")
    probe = probes.pop()
    calls36 = [row for row in added_calls if row["address"] < probe]
    require([row["target"] for row in calls36] == [probe, wrappers["detach_v3"]["body"], probe],
            "Native IDTR pre/detach/post call order differs")
    prologue = bytes_at(image, probe, 11)
    require(prologue[:7] == b"\x55\x48\x89\xe5\x48\x81\xec", "Native SIDT private prologue differs")
    probe_frame = int.from_bytes(prologue[7:11], "little")
    require(0 < probe_frame < 65536, "Native SIDT private stack frame differs")
    stores = [(at, code, operand) for at, (code, op, operand) in decoded.items()
              if probe <= at < first_wrapper and op in ("sidt", "sidtq")]
    require(len(stores) == 1 and stores[0][1] == b"\x0f\x01\x0a",
            "Native IDTR observation is not one exact SIDT through RDX")
    store_at, store_raw, _ = stores[0]
    require(bytes_at(image, store_at - 7, 7) == bytes.fromhex("f6c20f74020f0b"),
            "Native SIDT alignment branch does not expose its actual instruction boundary")
    new_points.update({"idtr-detach-body-enter": start, "idtr-probe-body-enter": probe,
        "idtr-store": store_at, "idtr-pre-return": calls36[0]["return_address"],
        "idtr-v3-return": calls36[1]["return_address"], "idtr-post-return": calls36[2]["return_address"]})
    return dict(wrappers=wrappers,
        quiet_call=dict(address=quiet_at, return_address=quiet_at + 5,
                        target=wrappers["quiet"]["body"], hex=quiet_raw.hex()),
        lease_call=dict(address=lease_at, return_address=lease_at + 5,
                        target=wrappers["lease"]["body"], hex=lease_raw.hex()),
        detach_quiet_calls=detach_calls,
        idtr=dict(probe_body=probe, probe_frame_bytes=probe_frame, calls=calls36,
                  sidt=dict(address=store_at, hex=store_raw.hex(), destination_register="rdx",
                            alignment_branch=store_at - 4)),
        points=dict(new_points, **{"lease-body-enter": wrappers["lease"]["body"],
                "quiet-body-enter": wrappers["quiet"]["body"],
                "release-body-enter": wrappers["release"]["body"],
                "release-quiet-return": quiet_at + 5, "release-step-return": lease_at + 5}))


def restore_layout(image, decoded, native, source, evidence):
    """Bind the unchanged 300-byte provider and both permanent native frames."""
    start, size = native['address'], native['bytes']
    require(size == 300 and native['text_sha256'] ==
            'cff46eafd3a1e9fe2da10036041e67ab41f15fca0c4fce0a27b5e24d9e2b07b8',
            'Restore provider is not the complete frozen native object')
    exported = native['exports']
    require(set(exported) == {'hia_restore_frame'} and exported['hia_restore_frame'] ==
            dict(address=start + 256, offset=256, bytes=44), 'Restore public ABI differs')
    symbols = {name: row['value'] for name, row in image['symbols'].items()}
    source_frame = symbols['owner_terminal_v5_restore_frame']
    require(source.CALL_RESERVATION == 512 and source_frame % 16 == 0 and
            symbols['owner_terminal_v5_restore_frame_end'] == source_frame + 160 and
            symbols['owner_terminal_v5_frame_guard_lo'] == source_frame - 16 and
            symbols['owner_terminal_v5_frame_guard_hi'] == source_frame + 160,
            'Independent terminal restore frame geometry differs')
    require(image['sections']['.rodata']['address'] <= source_frame - 16 and
            source_frame + 176 <= image['sections']['.rodata']['address'] + image['sections']['.rodata']['size'] and
            source_frame + 176 <= symbols['pml4'], 'Terminal restore frame overlaps mutable owner storage')
    expected = evidence.restore_frame(symbols)
    require(bytes_at(image, source_frame, 160) == expected and
            bytes_at(image, source_frame - 16, 16) == struct.pack('<2Q', 0x123456780badcafe, 0) and
            bytes_at(image, source_frame + 160, 16) == struct.pack('<2Q', 0x87654321c001d00d, 0),
            'Complete terminal restore frame or guards differ')
    require(symbols['owner_terminal_v5_pre_call_stack'] == symbols['pml4'] + 219664 and
            symbols['owner_terminal_v5_reserved_rsp'] == symbols['owner_terminal_v5_pre_call_stack'] + 16392,
            'New permanent observation storage overlaps retained v4 storage')
    raw = bytes_at(image, start, size)
    require(raw[:11] == bytes.fromhex('554889e54881ec60020000') and
            raw[256:267] == bytes.fromhex('554889e54881ec50000000'),
            'Restore native wrapper/body frames differ')
    private_call = start + 291
    private_raw = raw[291:296]
    require(private_raw == bytes.fromhex('e8d8feffff') and
            private_call + 5 + int.from_bytes(private_raw[1:], 'little', signed=True) == start,
            'Restore public-to-private call differs')
    require(raw[84:90] == bytes.fromhex('74020f0b9c5a') and
            raw[219:226] == bytes.fromhex('f6c20275020f0b') and
            raw[226:254] == bytes.fromhex('4889c4415f415e415d415c415b415a415941585d5f5e5a595b5848cf') and
            raw[254:256] == b'\x0f\x0b',
            'Restore observed targets or complete nonreturning pop/IRET suffix differ')
    address = symbols['owner_terminal_v5_restore_call']
    code, op, _ = decoded[address]
    require(op in ('call', 'callq') and len(code) == 5 and code[0] == 0xe8 and
            address + 5 + int.from_bytes(code[1:], 'little', signed=True) == start + 256 and
            symbols['owner_terminal_v5_unexpected_return'] == address + 5,
            'Terminal handoff does not call the exact native restore entry')
    branches = [(at, code) for at, (code, op, _) in decoded.items() if at + len(code) == address and
                op in ('jmp', 'jmpq') and code in (b'\xeb\0', b'\xe9\0\0\0\0')]
    require(len(branches) == 1, 'Terminal restore call lacks an actual TB entry boundary')
    return dict(public_entry=start + 256, public_frame_bytes=80, private_body=start,
        private_frame_bytes=608, private_call=private_call, private_return=private_call + 5,
        caller_call=dict(address=address, return_address=address + 5, target=start + 256, hex=code.hex()),
        call_reservation_bytes=512, deepest_old_stack_write_from_reserved_rsp=-728,
        complete_frame=dict(address=source_frame, bytes=160, hex=expected.hex(),
                            sha256=hashlib.sha256(expected).hexdigest()),
        nonreturning_suffix=dict(address=start + 226, bytes=28, hex=raw[226:254].hex(),
                                iret_address=start + 252, direct_iret_tb_observation_claimed=False),
        points={'restore-body-enter': start, 'restore-flags-check': start + 88,
                'restore-pivot': start + 226, 'restore-private-return': start + 296},
        old_task_storage_remains_allocated=True, retained_call_return_records=2,
        whole_frame_linked_bytes_bound=True, hardware_page_write_protection_claimed=False,
        physical_reclamation_claimed=False)


def image_binding(guest, image, observer, providers, repository, tools):
    original = MODULES["test_x86_owner_current_frame_qemu"]
    elf = MODULES["virtio_blk_legacy_support"].elf
    protocol = MODULES["runtime103_qmp_binding"]
    evidence = MODULES["x86_owner_terminal_restore_evidence_v5"]
    source = MODULES["x86_owner_terminal_restore_source_v5"]
    source_report = source.check(repository)
    require(identity(Path(repository) / original.LINKER)["sha256"] == original.LINKER_SHA,
            "Frozen terminal linker script differs")
    a, b = elf(Path(guest).read_bytes()), elf(Path(image).read_bytes())
    require((a["bits"], b["bits"], a["kind"], b["kind"]) == (64, 32, 2, 2), "Terminal ELF forms differ")
    allocated = {n: r for n, r in a["sections"].items() if r["flags"] & 2 and r["size"]}
    other = {n: r for n, r in b["sections"].items() if r["flags"] & 2 and r["size"]}
    require(set(allocated) == set(other) == {".multiboot", ".text", ".rodata", ".bss"},
            "Terminal allocated section universe differs")
    immutable = []
    for name, row in allocated.items():
        require(all(row[k] == other[name][k] for k in ("address", "size", "flags", "type", "data")),
                "Terminal ELF32 and ELF64 bytes differ")
        if row["type"] != 8:
            require(not row["flags"] & 1, "Unexpected writable file-backed terminal section")
            immutable.append(dict(name=name, address=row["address"], bytes=row["size"], hex=row["data"].hex()))
    symbols = {n: r["value"] for n, r in a["symbols"].items()}
    require(symbols == {n: r["value"] for n, r in b["symbols"].items()}, "Terminal ELF symbols differ")
    loads = [r for r in a["segments"] if r["type"] == 1]
    require(len(loads) == 2 and all(r["address"] == r["physical"] for r in loads), "Terminal load geometry differs")
    bss = a["sections"][".bss"]
    symbols.update(__kernel_start=min(r["physical"] for r in loads),
        __kernel_end=max(r["physical"] + r["memory_bytes"] for r in loads),
        __bss_start=bss["address"], __bss_end=bss["address"] + bss["size"])
    require(symbols["__kernel_start"] == 0x100000 and symbols["__kernel_end"] == symbols["__bss_end"] < 0x400000,
            "Terminal image leaves the fixed mapped domain")
    abi = protocol.strict_json((Path(repository) / "compatibility/x86-owner-current-frame-caller-v1-abi.json").read_bytes())
    require(all(symbols[n] - bss["address"] == v for n, v in abi["source_geometry"]["relative_offsets"].items()),
            "Original parent BSS offsets changed")
    require(symbols["pml4"] == bss["address"] and all(
        symbols[name] - symbols["pml4"] == offset for name, offset in
        {"idt": 16384, "irq_dispatch_slot": 66008, "owner_registration": 66104,
         "owner_epoch": 66200, "active_task": 65896}.items()),
        "HIA route-detachment fixed physical layout differs")
    require(all(symbols[name] - symbols["pml4"] == offset for name, offset in {
        "owner_terminal_v4_scratch_guard_lo": 211280,
        "owner_terminal_v4_scratch_padding": 211288,
        "owner_terminal_v4_idtr_scratch": source.SCRATCH_OFFSET,
        "owner_terminal_v4_scratch_guard_hi": 211312}.items()),
        "Native SIDT scratch does not follow every complete v3 allocation")
    require(source.SCRATCH_OFFSET == 211296 and symbols["owner_terminal_v4_idtr_scratch"] % 16 == 0 and
        bytes_at(a, symbols["owner_terminal_v4_bad_idtr"], 16) == struct.pack("<HQ6x", 4094, symbols["idt"]) and
        bytes_at(a, symbols["idt_ptr"], 10) == struct.pack("<HQ", 4095, symbols["idt"]),
        "SIDT fixture descriptor address/limit stimulus differs")
    require(symbols["owner_terminal_control_stack"] >= bss["address"] + 66280 and
        symbols["owner_terminal_control_stack_top"] - symbols["owner_terminal_control_stack"] == 65536 and
        symbols["owner_terminal_control_stack_top"] % 16 == 0, "Terminal control stack overlaps parent storage")
    require(set(providers) == {"schedule", "restore", "irq", "owner"}, "Terminal provider universe differs")
    code = a["sections"][".text"]
    native, intervals = {}, []
    for name, record in providers.items():
        obj, text, exports = original.native_object(read(record["object"]))
        require(not any(n.startswith(".hia.") for n in obj["sections"]),
                "Terminal provider retains HIA metadata: " + name)
        shifts = {symbols[n] - r["value"] for n, r in exports.items()}
        require(len(shifts) == 1, "Terminal provider exports do not bind a whole object")
        address = shifts.pop()
        require(bytes_at(a, address, text["size"]) == text["data"], "Whole native provider absent: " + name)
        intervals.append((address, address + text["size"], name))
        native[name] = dict(object=record["object"], address=address, bytes=text["size"],
            text_sha256=hashlib.sha256(text["data"]).hexdigest(),
            exports={n: dict(address=symbols[n], offset=r["value"], bytes=r["size"]) for n, r in exports.items()})
    intervals.sort()
    require(all(x[1] <= y[0] for x, y in zip(intervals, intervals[1:])), "Terminal native objects overlap")
    decoded = original.decoded_rows(guest, tools)
    points, calls = {}, {}
    entries = dict(initialize="hia_owner_lease_initialize", acquire="hia_owner_lease_step",
                   current="hia_owner_current_frame", select="hia_owner_lease_select_mutate", eoi="f4",
                   restore="hia_restore_frame")
    for name, symbol in entries.items():
        address = symbols[symbol]
        matches = [(at, raw) for at, (raw, op, operand) in decoded.items() if op in ("call", "callq") and
                   len(raw) == 5 and raw[0] == 0xe8 and at + 5 + int.from_bytes(raw[1:], "little", signed=True) == address and
                   symbols["_start"] <= at < symbols["owner_terminal_task0"]]
        require(len(matches) == 1, "Original terminal caller call inventory differs: " + name)
        at, raw = matches[0]
        calls[name] = dict(address=at, return_address=at + 5, target=address, hex=raw.hex())
        points[name + "-enter"] = address
        if name != "restore":
            points[name + "-return"] = at + 5
    require(native["irq"]["text_sha256"] == original.RF_TEXT_SHA, "Terminal IRQ provider is not the fixed RF object")
    points.update({"irq-enter": symbols["hia_irq_entry"], "irq-return": symbols["hia_irq_entry"] + 321,
        "irq-capture-flags": symbols["hia_irq_entry"] + 227, "irq-selected-flags": symbols["hia_irq_entry"] + 521,
        "irq-switch": symbols["hia_irq_entry"] + 532, "quarantine": symbols["owner_lease_quarantine"],
        "abort": symbols["abort"]})
    points.update({name: symbols[symbol] for name, symbol in evidence.TERMINAL_SYMBOLS.items()})
    internal = native_layout(a, decoded, native["owner"])
    internal["restore"] = restore_layout(a, decoded, native["restore"], source, evidence)
    points.update(internal["points"])
    points.update(internal["restore"]["points"])
    evidence.filter_spec(points)
    for stem, target in (("quiet_before", "hia_owner_terminal_quiet"), ("dirty", "hia_owner_terminal_release"),
                         ("release", "hia_owner_terminal_release"), ("stale", "hia_owner_terminal_release"),
                         ("quiet_after", "hia_owner_terminal_quiet")):
        at = symbols["owner_terminal_" + stem + "_call"]
        raw, op, operand = decoded[at]
        require(op in ("call", "callq") and len(raw) == 5 and raw[0] == 0xe8 and
                at + 5 + int.from_bytes(raw[1:], "little", signed=True) == symbols[target] and
                symbols["owner_terminal_" + stem + "_return"] == at + 5, "Terminal direct native call differs")
    for stem, target in (("quiesce_refuse", "hia_owner_terminal_quiesce_v3"),
                         ("quiesce", "hia_owner_terminal_quiesce_v3"),
                         ("detach_refuse", "hia_owner_terminal_detach_idtr_v4"),
                         ("detach", "hia_owner_terminal_detach_idtr_v4")):
        at = symbols["owner_terminal_v3_" + stem + "_call"]
        raw, op, operand = decoded[at]
        require(op in ("call", "callq") and len(raw) == 5 and raw[0] == 0xe8 and
                at + 5 + int.from_bytes(raw[1:], "little", signed=True) == symbols[target] and
                symbols["owner_terminal_v3_" + stem + "_return"] == at + 5,
                "Teardown caller direct native call differs")
    for stem in ("alias", "idtr_bad"):
        at = symbols["owner_terminal_v4_" + stem + "_call"]
        raw, op, operand = decoded[at]
        require(op in ("call", "callq") and len(raw) == 5 and raw[0] == 0xe8 and
                at + 5 + int.from_bytes(raw[1:], "little", signed=True) == symbols["hia_owner_terminal_detach_idtr_v4"] and
                symbols["owner_terminal_v4_" + stem + "_return"] == at + 5,
                "SIDT admission-control direct native call differs")
    done = symbols["owner_terminal_done"]
    completion = [(at, raw) for at, (raw, op, operand) in decoded.items() if at + len(raw) == done and
                  op in ("jmp", "jmpq") and raw in (b"\xeb\0", b"\xe9\0\0\0\0")]
    require(len(completion) == 1, "Terminal completion lacks its explicit observable branch boundary")
    completion_at, completion_raw = completion[0]
    bound = bind_observer(Path(observer).read_bytes(), [a, b])
    return dict(symbols=symbols, immutable_sections=immutable, native=native, calls=calls, points=points,
        terminal_completion_branch=dict(address=completion_at, target=done, hex=completion_raw.hex()),
        internal_calls=internal, caller_relocation_binding=bound, source_derivation=source_report,
        complete_whole_object_binding=True, production_default_changed=False)


def build_commands(repository, output, providers, tools):
    original = MODULES["test_x86_owner_current_frame_qemu"]
    source = MODULES["x86_owner_terminal_restore_source_v5"]
    repository, output = Path(repository), Path(output)
    observer, guest, image = (output / n for n in ("observer.o", "guest.elf", "guest32.elf"))
    return [[tools["cc"]["path"], "-m64", "-c", "-nostdlib", "-fno-pie", str(repository / source.CANDIDATE), "-o", str(observer)],
        [tools["ld"]["path"], "-nostdlib", "-z", "noexecstack", "-z", "max-page-size=0x1000", "-T",
         str(repository / original.LINKER), "-o", str(guest), str(observer),
         *[providers[n]["object"]["path"] for n in ("schedule", "restore", "irq", "owner")]],
        [tools["objcopy"]["path"], "-O", "elf32-i386", str(guest), str(image)]]


def build(repository, owner_report, rf_directory, idtr_report, output, tools):
    repository, output = Path(repository), Path(output)
    original = MODULES["test_x86_owner_current_frame_qemu"]
    owner = MODULES["build_x86_owner_current_frame_v1"].verify(owner_report)
    release = MODULES["build_x86_owner_terminal_teardown_v4"].verify(idtr_report)
    require(release["owner_report"] == identity(owner_report), "Integrated provider selected another owner report")
    providers = original.providers(repository, owner, Path(rf_directory), output / "providers", tools)
    providers["owner"] = dict(object=release["object"])
    source = MODULES["x86_owner_terminal_restore_source_v5"]
    source.check(repository)
    observer, guest, image = (output / n for n in ("observer.o", "guest.elf", "guest32.elf"))
    commands = build_commands(repository, output, providers, tools)
    records = []
    for index, command in enumerate(commands):
        result = subprocess.run(command, cwd=output, capture_output=True, timeout=60)
        out, err = output / ("build-%d.stdout" % index), output / ("build-%d.stderr" % index)
        out.write_bytes(result.stdout)
        err.write_bytes(result.stderr)
        record = dict(command=command, cwd=str(output), returncode=result.returncode, stdout=identity(out), stderr=identity(err))
        write(output / ("build-%d.json" % index), record)
        records.append(record)
        require(result.returncode == 0 and not result.stdout and not result.stderr, "Terminal image build failed")
    bound = image_binding(guest, image, observer, providers, repository, tools)
    return dict(schema=SCHEMA, owner_report=identity(owner_report), idtr_report=identity(idtr_report),
        providers=providers, observer=identity(observer), guest=identity(guest), image=identity(image),
        commands=records, binding=bound, actual_provider_compilations=6, actual_guest_executions=0)


def verify_build(built, repository, tools):
    require(set(built) == {"schema", "owner_report", "idtr_report", "providers", "observer", "guest", "image",
            "commands", "binding", "actual_provider_compilations", "actual_guest_executions"} and
            built["schema"] == SCHEMA and built["actual_provider_compilations"] == 6 and
            built["actual_guest_executions"] == 0, "Terminal build report scope differs")
    output = Path(built["observer"]["path"]).parent
    require(all(Path(built[key]["path"]) == output / name for key, name in
                (("observer", "observer.o"), ("guest", "guest.elf"), ("image", "guest32.elf"))),
            "Terminal build artifact pathname roles differ")
    for key in ("owner_report", "idtr_report", "observer", "guest", "image"):
        read(built[key])
    owner = MODULES["build_x86_owner_current_frame_v1"].verify(built["owner_report"]["path"])
    release = MODULES["build_x86_owner_terminal_teardown_v4"].verify(built["idtr_report"]["path"])
    require(release["owner_report"] == built["owner_report"], "Integrated owner report binding differs")
    require(built["providers"]["owner"] == dict(object=release["object"]),
            "Terminal selected another integrated native teardown object")
    original = MODULES["test_x86_owner_current_frame_qemu"]
    for name in ("schedule", "restore", "irq"):
        row = built["providers"][name]
        source_path, source_hash, object_hash, aliases = original.PROVIDERS[name]
        require(row["source"] == identity(Path(repository) / source_path) and row["source"]["sha256"] == source_hash and
                row["aliases"] == aliases and len(row["compilations"]) == 2, "Provider source/alias contract differs")
        compiler = owner["qualification"]["compiler"]
        if name == "irq":
            compiler = row["compiler"]
            qualification = MODULES["bootstrap_hia_kernel_rf"].validate_compiler(Path(compiler["path"]).parent)
            require(row["rf_qualification"] == qualification and
                    compiler["sha256"] == qualification["artifacts"]["compiler-rebuilt-2"], "RF compiler qualification differs")
            read(row["rf_compiler_report"])
        require(compiler == row["compiler"], "Provider compiler differs")
        read(compiler)
        provider_dir = output / "providers"
        require(MODULES["runtime103_qmp_binding"].strict_json((provider_dir / (name + "-attempts.json")).read_bytes()) ==
                row["compilations"], "Provider retained compilation receipts differ")
        for ordinal, attempt in enumerate(row["compilations"], 1):
            require(set(attempt) == {"command", "environment", "cwd", "returncode", "object", "stderr"} and
                    attempt["command"] == [compiler["path"]] and attempt["environment"] == {"PATH": ""} and
                    attempt["cwd"] == str(provider_dir) and
                    attempt["object"]["path"] == str(provider_dir / ("%s-%d.o" % (name, ordinal))) and
                    attempt["stderr"]["path"] == str(provider_dir / ("%s-%d.stderr" % (name, ordinal))) and
                    attempt["returncode"] == 0 and attempt["object"]["sha256"] == object_hash and
                    not read(attempt["stderr"]), "Provider actual compilation differs")
            read(attempt["object"])
        require(row["original_object"] == row["compilations"][0]["object"], "Original native provider selection differs")
        alias_command = [tools["objcopy"]["path"]]
        for old, new in sorted(aliases.items()):
            alias_command += ["--redefine-sym", old + "=" + new]
        alias_command += [row["original_object"]["path"], str(provider_dir / (name + "-linked.o"))]
        require(row["alias_command"] == alias_command and row["object"]["path"] == alias_command[-1] and
                row["pinned_legacy_object_sha256"] == object_hash and row["compiler_generation"] ==
                ("fresh separate RF profile" if name == "irq" else "fresh original b19 profile"),
                "Provider alias command or compiler role differs")
        text = original.alias_relation(read(row["original_object"]), read(row["object"]), aliases)
        require(row["whole_text_bytes"] == text["size"] and row["whole_text_sha256"] ==
                hashlib.sha256(text["data"]).hexdigest(), "Whole provider text receipt differs")
    expected_commands = build_commands(repository, output, built["providers"], tools)
    require(type(built["commands"]) is list and len(built["commands"]) == 3,
            "Terminal build command inventory differs")
    for index, (record, command) in enumerate(zip(built["commands"], expected_commands, strict=True)):
        require(set(record) == {"command", "cwd", "returncode", "stdout", "stderr"} and
                record["command"] == command and record["cwd"] == str(output) and
                record["stdout"]["path"] == str(output / ("build-%d.stdout" % index)) and
                record["stderr"]["path"] == str(output / ("build-%d.stderr" % index)) and
                record["returncode"] == 0 and not read(record["stdout"]) and not read(record["stderr"]),
                "Terminal build command did not succeed cleanly")
        require(MODULES["runtime103_qmp_binding"].strict_json((Path(record["cwd"]) / ("build-%d.json" % index)).read_bytes()) == record,
                "Terminal command record differs")
    bound = image_binding(built["guest"]["path"], built["image"]["path"], built["observer"]["path"],
                          built["providers"], repository, tools)
    require(bound == built["binding"], "Terminal whole-image readback differs")
    return bound


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository", type=Path, default=ROOT)
    parser.add_argument("--support-root", type=Path)
    parser.add_argument("--owner-report", type=Path, required=True)
    parser.add_argument("--rf-compiler-dir", type=Path, required=True)
    parser.add_argument("--idtr-report", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    configure(args.repository, args.support_root)
    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)
    tools = {n: identity(shutil.which(n)) for n in ("cc", "ld", "objcopy", "objdump")}
    result = dict(status="FAIL", tools=tools, source_inputs=sources(args.repository.resolve()))
    try:
        result["build"] = build(args.repository.resolve(), args.owner_report.resolve(), args.rf_compiler_dir.resolve(),
                                args.idtr_report.resolve(), out, tools)
        verify_build(result["build"], args.repository.resolve(), tools)
        result["status"] = "BUILT"
    finally:
        write(out / "report.json", result)
    print(json.dumps(dict(status=result["status"], image=result["build"]["image"], actual_guest_executions=0), sort_keys=True))


if __name__ == "__main__":
    main()
