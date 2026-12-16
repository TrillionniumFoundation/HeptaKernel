#!/usr/bin/env python3
"""Shared, closed-profile static relation for three exact original scalar objects.

Reads ordinary files and asks objdump to decode bytes. It never loads a subject
library, runs a subject entry, compiles, links, or edits code. Formula profiles
and instruction forms are fixed in this source, not supplied by users or hooks.
The Python checker and finite instruction semantics are trusted, not formally
verified by a proof assistant.
"""
import argparse
import copy
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import struct
import subprocess
import sys
import zipfile

COMPILER_SHA256 = "399b766d97008563dcc2d1d504b4c1f056e5ea9e79ced34fe869f01a53427936"
LOCK_SHA256 = "ce37257bbe76a22bf02bf22b6472b3185d2903ae23ea449c688539faa53b89bb"
PROFILES = json.loads(r'''{
  "linux-data-rlimit": {
    "slug": "linux-data-rlimit",
    "schema": "heptakernel.linux-data-rlimit-machine-relation.v1",
    "compile_schema": "heptakernel.linux-data-rlimit-compile.v1",
    "wrapper": "check_linux_data_rlimit_machine.py",
    "export": "native_linux_check_data_rlimit",
    "arguments": [
      "rlim",
      "new_brk",
      "start_brk",
      "end_data",
      "start_data"
    ],
    "object_bytes": 1712,
    "object_sha256": "5b9937ad57aa999d222c16eaa8e17d08c7c95c61824e4fe8843551bb11d67539",
    "text_bytes": 602,
    "text_sha256": "6fa6816a3c69abcfbc80af94d31b506bd5117973e82c36f1f74c666e2771f572",
    "abi_bytes_sha256": "a18da0a87c694c7bea734ab60fe485a5d428dbd0e6de23ee879a744eeb57046e",
    "source_bytes": 1020,
    "source_sha256": "e57c72c53ee1d91111ed009d3ba7560db0116509c1cd885323936d658c356da8",
    "abi_path": "compatibility/linux-data-rlimit-abi.json",
    "proof_path": "compatibility/linux-data-rlimit-static-proof.json",
    "source_pins": {
      "tools/author_linux_data_rlimit.py": {
        "bytes": 15718,
        "sha256": "0cbf759d967e6577ba55ce306362a250ca36b9e21e747b7b5e6b62233cb0547f"
      },
      "src/linux_data_rlimit.hepta": {
        "bytes": 1020,
        "sha256": "e57c72c53ee1d91111ed009d3ba7560db0116509c1cd885323936d658c356da8"
      },
      "compatibility/linux-data-rlimit-abi.json": {
        "bytes": 4658,
        "sha256": "f2828ae132c49e5491eb50f7d19b9925a8146dbbdfa76005921bb96879b7b19d"
      },
      "compatibility/linux-data-rlimit-static-proof.json": {
        "bytes": 4113,
        "sha256": "0a9b102d28c6592c88c1177532a708cc4dda2503382a5ec410e9d806497236aa"
      },
      "docs/linux-data-rlimit.md": {
        "bytes": 6337,
        "sha256": "b457bc32649e26cfad364b9920e83d0727f869c6c976dd25f76b80d8926ef1f6"
      }
    },
    "entry": 513,
    "instructions": 104,
    "branch_sites": [
      149,
      417
    ],
    "call_site": 588,
    "stack_depth": 1048,
    "archive_prefix": "build/linux-data-rlimit-native/",
    "return_paths": 3
  },
  "linux-mmap-hint": {
    "slug": "linux-mmap-hint",
    "schema": "heptakernel.linux-mmap-hint-machine-relation.v1",
    "compile_schema": "heptakernel.linux-mmap-hint-compile.v1",
    "wrapper": "check_linux_mmap_hint_machine.py",
    "export": "native_linux_round_hint_to_min",
    "arguments": [
      "hint",
      "mmap_min_addr"
    ],
    "object_bytes": 1696,
    "object_sha256": "d9b192f77e61e49e33350f7d5a913a7738033534ba4ee18c3b56eded4102df97",
    "text_bytes": 586,
    "text_sha256": "478b0ab5c7aa80bbf3fa3b59420bd8ec9270047b856a1ff83cbbf5a7f5ce34f0",
    "abi_bytes_sha256": "593a822ed70afbc295e2bed6a8211f39c4e026fd720e8e0f63ff0b7558f7f3ea",
    "source_bytes": 939,
    "source_sha256": "2f6e1b117ff7919d9d235a28f812efff8abda0dc68e52fb73ba6a60f8cbdf8cf",
    "abi_path": "compatibility/linux-mmap-hint-abi.json",
    "proof_path": "compatibility/linux-mmap-hint-static-proof.json",
    "source_pins": {
      "tools/author_linux_mmap_hint.py": {
        "bytes": 17006,
        "sha256": "0844e8dd1f0f69a07dc2bd2a753c904284ebd4228be9ec03a7bb903a97c25367"
      },
      "src/linux_mmap_hint.hepta": {
        "bytes": 939,
        "sha256": "2f6e1b117ff7919d9d235a28f812efff8abda0dc68e52fb73ba6a60f8cbdf8cf"
      },
      "compatibility/linux-mmap-hint-abi.json": {
        "bytes": 5574,
        "sha256": "c3831204292b6510dc39ba3da591dc0a6f236efb610f33fa84ffd4cc16447855"
      },
      "compatibility/linux-mmap-hint-static-proof.json": {
        "bytes": 4623,
        "sha256": "58a591ea34375e9edd3d222edbfcc60c453cf16f2e33660ff036502abcc3648d"
      },
      "docs/linux-mmap-hint.md": {
        "bytes": 7124,
        "sha256": "a7e046ac5cfbdf4b856f43559f2f1ff8825145cbb9665e7862dbf38c87473cd3"
      }
    },
    "entry": 527,
    "instructions": 100,
    "branch_sites": [
      148,
      316
    ],
    "call_site": 572,
    "stack_depth": 968,
    "archive_prefix": "build/linux-mmap-hint-native/",
    "return_paths": 3
  },
  "linux-brk-preflight": {
    "slug": "linux-brk-preflight",
    "schema": "heptakernel.linux-brk-preflight-machine-relation.v1",
    "compile_schema": "heptakernel.linux-brk-preflight-compile.v1",
    "wrapper": "check_linux_brk_preflight_machine.py",
    "export": "native_linux_brk_preflight",
    "arguments": [
      "new_brk",
      "min_brk",
      "start_brk",
      "end_data",
      "start_data",
      "rlim"
    ],
    "object_bytes": 1928,
    "object_sha256": "46cc4efd32a54ef3f6f20634e69b56ab64ebf6620854080dd0f374ecfdbfeb22",
    "text_bytes": 822,
    "text_sha256": "2845da4f461c1d1ad2f47b5efe638100c09e056cea4a9bbb9432b2ba2ec58db7",
    "abi_bytes_sha256": "9433870ceea5bf1f52b8ac0fd34007537e7b7ee98b5eb1dd75131ed443de8d74",
    "source_bytes": 1290,
    "source_sha256": "782457a8fdedeba59842f4e8118f87ef516e0d9e00604af3af4c534517520017",
    "abi_path": "compatibility/linux-brk-preflight-abi.json",
    "proof_path": "compatibility/linux-brk-preflight-static-proof.json",
    "source_pins": {
      "tools/author_linux_brk_preflight.py": {
        "bytes": 12397,
        "sha256": "625d659cde2662e9c23da900a22d87124a52e13cf3a395e16857f2c0a7db4efa"
      },
      "src/linux_brk_preflight.hepta": {
        "bytes": 1290,
        "sha256": "782457a8fdedeba59842f4e8118f87ef516e0d9e00604af3af4c534517520017"
      },
      "compatibility/linux-brk-preflight-abi.json": {
        "bytes": 4336,
        "sha256": "e9daa94a9175047dd75730f619dcffaf13adfd6c62b6887291730543b804449d"
      },
      "compatibility/linux-brk-preflight-static-proof.json": {
        "bytes": 3663,
        "sha256": "76d87dcafe0c981b74ba3f46bedebe66be1ab7906b5bf7ea4b065e5de216c55b"
      },
      "docs/linux-brk-preflight.md": {
        "bytes": 4704,
        "sha256": "f23b48a3ef1b05279df70d1401bde3f76932cc26bbe034a93d7ed9a735c565b7"
      }
    },
    "entry": 723,
    "instructions": 139,
    "branch_sites": [
      146,
      359,
      627
    ],
    "call_site": 808,
    "stack_depth": 1176,
    "archive_prefix": "build/linux-brk-preflight-native/",
    "return_paths": 4
  }
}''')

M = 1 << 64
MASK = M - 1
REGISTERS = ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
             "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15")
CALLEE_SAVED = ("rbx", "rbp", "r12", "r13", "r14", "r15")
ARG_REGS = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def git_blob(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()


def identity(path, raw=None):
    path = Path(path).resolve()
    if raw is None:
        raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw), git_blob=git_blob(raw))


def read_bound(path, ledger):
    path = Path(path).resolve()
    require(path.is_file(), "missing input " + str(path))
    raw = path.read_bytes()
    row = identity(path, raw)
    key = str(path)
    require(key not in ledger or ledger[key] == row, "changed input " + key)
    ledger[key] = row
    return raw


def verify_inventory(report_path, ledger, profile):
    EXPORT = profile["export"]
    SOURCE_PINS = profile["source_pins"]
    SOURCE_SHA256 = profile["source_sha256"]
    TEXT_SHA256 = profile["text_sha256"]
    TEXT_BYTES = profile["text_bytes"]
    OBJECT_SHA256 = profile["object_sha256"]
    arity = len(profile["arguments"])
    report_path = Path(report_path).resolve()
    root = report_path.parent
    report = json.loads(read_bound(report_path, ledger))
    require(report["schema"] == profile["compile_schema"]
            and report["status"] == "PASS", "wrong original compile receipt")
    require(report["subject_entries_executed"] == 0
            and report["native_libraries_loaded"] == 0
            and report["native_compilations"] == 2
            and report["identical_empty_PATH_compiles"] == 2,
            "compile-only receipt counters")
    inventory = report["artifact_inventory"]
    require(isinstance(inventory, dict) and inventory, "missing artifact inventory")
    for name, expected in sorted(inventory.items()):
        relative = PurePosixPath(name)
        require(not relative.is_absolute() and ".." not in relative.parts,
                "unsafe inventory path")
        path = root / relative
        require(not path.is_symlink() and path.resolve().is_relative_to(root),
                "inventory symlink or escape")
        raw = read_bound(path, ledger)
        require(len(raw) == expected["bytes"] and sha(raw) == expected["sha256"]
                and git_blob(raw) == expected["git_blob"], "inventory bytes " + name)
    exclusions = set(report["artifact_inventory_excludes"])
    actual = {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()}
    require(actual == set(inventory) | exclusions, "unlisted or missing artifacts")
    obj = read_bound(root / "original.o", ledger)
    require(len(obj) == profile["object_bytes"] and sha(obj) == OBJECT_SHA256, "wrong original object")
    require(report["original_object"]["sha256"] == sha(obj)
            and report["text_binding"]["original_complete_text_sha256"] == TEXT_SHA256
            and report["text_binding"]["original_complete_text_bytes"] == TEXT_BYTES,
            "object/text receipt mismatch")
    for n, run in enumerate(report["compile_runs"], 1):
        require(run["exit_code"] == 0 and run["environment"] == {"PATH": ""}
                and run["stdin_bytes"] == profile["source_bytes"]
                and run["stdin_sha256"] == SOURCE_SHA256, "compile provenance")
        require(read_bound(root / ("compile-%d.stdout" % n), ledger) == obj
                and not read_bound(root / ("compile-%d.stderr" % n), ledger),
                "original compile streams")
    require(len(report["compile_runs"]) == 2, "wrong compile run count")
    source_root = root / "inputs/source"
    for relative, pin in SOURCE_PINS.items():
        raw = read_bound(source_root / relative, ledger)
        require(len(raw) == pin["bytes"] and sha(raw) == pin["sha256"],
                "frozen source identity " + relative)
    abi = json.loads(read_bound(source_root / profile["abi_path"], ledger))
    proof = json.loads(read_bound(source_root / profile["proof_path"], ledger))
    require(abi["exports"] == [EXPORT] and abi["machine_argument_words"] == arity
            and [p["type"] for p in abi["parameters"]] == ["u64"] * arity
            and abi["result"] == "u64" and abi["effects"] == []
            and abi["imports"] == [] and abi["memory_roots"] == [], "source ABI")
    require(abi["source_sha256"] == proof["source_sha256"] == SOURCE_SHA256
            and proof["abi_sha256"] == SOURCE_PINS[profile["abi_path"]]["sha256"],
            "source proof binding")
    lock_raw = read_bound(source_root / "compatibility/hia-link-scalar-toolchain-lock.json", ledger)
    require(sha(lock_raw) == LOCK_SHA256, "scalar lock changed")
    lock = json.loads(lock_raw)
    require(lock["compiler_sha256"] == abi["compiler_contract"]["compiler_sha256"]
            == COMPILER_SHA256, "compiler binding")
    for name in ("compiler-seed", "compiler", "compiler-rebuilt-1", "compiler-rebuilt-2"):
        require(sha(read_bound(root / "inputs/scalar-compiler" / name, ledger))
                == COMPILER_SHA256, "compiler generation bytes")
    return obj, dict(report=identity(report_path), inventory_files=len(inventory),
                     original_object=identity(root / "original.o"),
                     original_native_compilations=2, new_native_compilations=0)



def verify_archive(archive_path, report_path, profile, ledger):
    """Bind a retained ZIP to every already-verified CI input; extract nothing."""
    archive_path = Path(archive_path).resolve()
    archive_raw = read_bound(archive_path, ledger)
    report_path = Path(report_path).resolve()
    root = report_path.parent
    report = json.loads(read_bound(report_path, ledger))
    expected_names = set(report["artifact_inventory"]) | set(report["artifact_inventory_excludes"])
    prefix = profile["archive_prefix"]
    with zipfile.ZipFile(io.BytesIO(archive_raw)) as archive:
        all_infos = archive.infolist()
        require(len({item.filename for item in all_infos}) == len(all_infos),
                "duplicate archive member")
        selected = {item.filename[len(prefix):]: item for item in all_infos
                    if item.filename.startswith(prefix)}
        require(set(selected) == expected_names, "archive component member set")
        require(sum(item.file_size for item in selected.values()) <= 32 * 1024 * 1024,
                "archive component exceeds bounded inspection size")
        for name, item in sorted(selected.items()):
            relative = PurePosixPath(name)
            require(not relative.is_absolute() and ".." not in relative.parts
                    and not item.is_dir() and not stat.S_ISLNK(item.external_attr >> 16)
                    and not item.flag_bits & 1, "unsafe archive member")
            saved = read_bound(root / relative, ledger)
            require(item.file_size == len(saved), "archive member declared size")
            require(archive.read(item) == saved, "archive/extracted byte mismatch: " + name)
    return dict(archive=identity(archive_path), prefix=prefix,
                component_members=len(selected), component_bytes=sum(
                    item.file_size for item in selected.values()),
                all_selected_members_identical=True, archive_members_executed=0)

def parse_object(raw, profile):
    EXPORT = profile["export"]
    OBJECT_SHA256 = profile["object_sha256"]
    TEXT_SHA256 = profile["text_sha256"]
    TEXT_BYTES = profile["text_bytes"]
    ABI_BYTES_SHA256 = profile["abi_bytes_sha256"]
    ENTRY = profile["entry"]
    arity = len(profile["arguments"])
    require(len(raw) == profile["object_bytes"] and sha(raw) == OBJECT_SHA256, "unbound object")
    require(raw[:16] == b"\x7fELF\x02\x01\x01" + b"\0" * 9, "ELF identity")
    h = struct.unpack_from("<HHIQQQIHHHHHH", raw, 16)
    require(h[:5] == (1, 62, 1, 0, 0) and h[6:12] == (0, 64, 0, 0, 64, 8)
            and h[12] == 4 and h[5] + 8 * 64 == len(raw), "ELF64 ET_REL header")
    rows = [struct.unpack_from("<IIQQQQIIQQ", raw, h[5] + i * 64) for i in range(8)]
    require(rows[0] == (0,) * 10, "nonzero null section")
    names_raw = raw[rows[4][4]:rows[4][4] + rows[4][5]]
    names = []
    sections = {}
    for i, r in enumerate(rows):
        require(r[0] < len(names_raw), "section name offset")
        end = names_raw.find(b"\0", r[0])
        require(end >= 0, "section name termination")
        name = names_raw[r[0]:end].decode("ascii")
        require(r[4] + r[5] <= h[5], "section extent")
        names.append(name)
        sections[name] = dict(index=i, row=r, data=raw[r[4]:r[4]+r[5]])
    require(names == ["", ".text", ".symtab", ".strtab", ".shstrtab",
                      ".note.GNU-stack", ".rela.text", ".hia.abi"], "section set")
    text = sections[".text"]["data"]
    require(rows[1][1:4] == (1, 6, 0) and rows[1][8:] == (16, 0)
            and len(text) == TEXT_BYTES and sha(text) == TEXT_SHA256, "complete text")
    require(not sections[".rela.text"]["data"] and not sections[".note.GNU-stack"]["data"],
            "external relocations or stack payload")
    require(rows[2][1] == 2 and rows[2][6:] == (3, 2, 8, 24), "symbol table shape")
    symbols_raw = sections[".symtab"]["data"]
    require(len(symbols_raw) == 72 and symbols_raw[:24] == b"\0" * 24, "symbol table size")
    local = struct.unpack_from("<IBBHQQ", symbols_raw, 24)
    public = struct.unpack_from("<IBBHQQ", symbols_raw, 48)
    require(local == (0, 3, 0, 1, 0, 0), "private text section symbol")
    strings = sections[".strtab"]["data"]
    require(strings == b"\0" + EXPORT.encode() + b"\0", "export string table")
    require(public == (1, 18, 0, 1, ENTRY, TEXT_BYTES-ENTRY), "public scalar wrapper")
    meta = sections[".hia.abi"]["data"]
    require(len(meta) == 352 and sha(meta) == ABI_BYTES_SHA256
            and meta[:32] == b"HIALNK01" + struct.pack("<QQQ", 1, 1, 320),
            "complete HIALNK01 header")
    rec = meta[32:]
    require(struct.unpack_from("<QQQQQ", rec) == (2, len(EXPORT), arity, 1, 0),
            "metadata kind/name/arity/result/effects")
    require(struct.unpack_from("<16Q", rec, 40) == (1,)*arity+(0,)*(16-arity)
            and rec[168:296] == EXPORT.encode()+b"\0"*(128-len(EXPORT))
            and struct.unpack_from("<QQQ", rec, 296) == (2, 0, 0), "metadata binding")
    return text, dict(object_bytes=len(raw), object_sha256=sha(raw),
                      text_bytes=len(text), text_sha256=sha(text), entry_offset=ENTRY,
                      export_bytes=TEXT_BYTES-ENTRY, metadata_sha256=sha(meta),
                      metadata_bytes=len(meta), external_relocations=0, imports=0)


def decode(text, profile):
    """Decode only exact observed long-mode encodings; all others fail."""
    fixed = [
        (b"\x55", "push_rbp", ()),
        (b"\x48\x89\xe5", "mov", ("rbp", "rsp")),
        (b"\x48\x8b\x04\x24", "load", ("rax", "rsp", 0)),
        (b"\x48\x39\xc8", "cmp", ("rax", "rcx")),
        (b"\x0f\x92\xc0", "setb_al", ()),
        (b"\x0f\x97\xc0", "seta_al", ()),
        (b"\x0f\x95\xc0", "setne_al", ()),
        (b"\x0f\xb6\xc0", "movzx_eax_al", ()),
        (b"\x48\x85\xc0", "test_self", ("rax",)),
        (b"\x48\x29\xc8", "sub", ("rax", "rcx")),
        (b"\x48\x01\xc8", "add", ("rax", "rcx")),
        (b"\x48\x21\xc8", "and", ("rax", "rcx")),
        (b"\x48\x89\xf8", "mov", ("rax", "rdi")),
        (b"\x48\x89\xf0", "mov", ("rax", "rsi")),
        (b"\x48\x89\xd0", "mov", ("rax", "rdx")),
        (b"\x48\x89\xc8", "mov", ("rax", "rcx")),
        (b"\x4c\x89\xc0", "mov", ("rax", "r8")),
        (b"\x4c\x89\xc8", "mov", ("rax", "r9")),
        (b"\xc9", "leave", ()),
        (b"\xc3", "ret", ()),
    ]
    memory = {
        b"\x48\x89\xb5": ("store", "rbp", "rsi"),
        b"\x48\x89\x85": ("store", "rbp", "rax"),
        b"\x48\x89\x82": ("store", "rdx", "rax"),
        b"\x48\x8b\x87": ("load", "rax", "rdi"),
        b"\x48\x8b\x85": ("load", "rax", "rbp"),
        b"\x48\x8b\x8d": ("load", "rcx", "rbp"),
        b"\x48\x8b\x95": ("load", "rdx", "rbp"),
        b"\x48\x8d\xbd": ("lea", "rdi", "rbp"),
        b"\x48\x8d\xb5": ("lea", "rsi", "rbp"),
    }
    decoded = {}
    at = 0
    while at < len(text):
        size = 0
        op = None
        args = ()
        for raw, name, operands in fixed:
            if text.startswith(raw, at):
                size, op, args = len(raw), name, operands
                break
        if op is None and text[at:at+3] in memory:
            require(at+7 <= len(text), "truncated memory encoding")
            op, a, b = memory[text[at:at+3]]
            args = (a, b, struct.unpack_from("<i", text, at+3)[0])
            size = 7
        if op is None and text.startswith(b"\x48\x81\xec", at):
            require(at+7 <= len(text), "truncated stack allocation")
            amount = struct.unpack_from("<i", text, at+3)[0]
            require(0 < amount <= 65536 and amount % 16 == 0, "stack allocation extent")
            size, op, args = 7, "sub_rsp", (amount,)
        if op is None and text.startswith(b"\x48\xb8", at):
            require(at+10 <= len(text), "truncated movabs")
            size, op, args = 10, "const64", ("rax", struct.unpack_from("<Q", text, at+2)[0])
        if op is None and text[at:at+1] in (b"\xe8", b"\xe9"):
            require(at+5 <= len(text), "truncated relative call/jump")
            size = 5
            op = "call" if text[at] == 0xe8 else "jmp"
            args = (at+size+struct.unpack_from("<i", text, at+1)[0],)
        if op is None and text.startswith(b"\x0f\x84", at):
            require(at+6 <= len(text), "truncated conditional branch")
            size, op = 6, "jz"
            args = (at+size+struct.unpack_from("<i", text, at+2)[0],)
        require(op is not None, "unsupported instruction at " + hex(at))
        decoded[at] = dict(pc=at, bytes=text[at:at+size].hex(), size=size, op=op, args=args)
        at += size
    require(at == len(text) and len(decoded) == profile["instructions"], "incomplete instruction decoding")
    for row in decoded.values():
        if row["op"] in ("call", "jmp", "jz"):
            require(row["args"][0] in decoded, "target is not an instruction boundary")
    return decoded


def u64(value):
    require(0 <= value < M, "constant outside u64")
    return ("u64", value)


def pointer(offset):
    return ("stack_pointer", offset)


def not_predicate(value):
    return value[1] if value[0] == "not" else ("not", value)


def is_word(value):
    return value[0] in ("u64", "argument", "initial_register", "initial_stack",
                        "add64", "sub64", "and64", "bool64")


def show(value):
    if isinstance(value, tuple):
        tag = value[0]
        if tag == "u64":
            return dict(kind="u64", hex="0x%016x" % value[1])
        if tag == "stack_pointer":
            return dict(kind=tag, entry_rsp_offset=value[1])
        return dict(kind=tag, operands=[show(v) for v in value[1:]])
    if isinstance(value, list):
        return [show(v) for v in value]
    if isinstance(value, dict):
        return {k: show(v) for k, v in value.items()}
    return value


def initial_state(profile):
    ARGUMENTS = profile["arguments"]
    regs = {name: ("initial_register", name) for name in REGISTERS}
    for reg, name in zip(ARG_REGS, ARGUMENTS):
        regs[reg] = ("argument", name)
    regs["rsp"] = pointer(0)
    return dict(pc=profile["entry"], regs=regs, memory={0: ("external_return",)},
                controls={0: "external-return"}, flags=None, call_stack=[],
                conditions=(), branches=[], trace=[], reads=[], writes=[],
                visited=set(), min_rsp=0, probe_reads=[], call_records=[])


def stack_offset(state):
    value = state["regs"]["rsp"]
    require(value[0] == "stack_pointer", "unresolved stack pointer")
    return value[1]


def set_rsp(state, offset):
    require(-65536 <= offset <= 8 and offset % 8 == 0, "stack extent/alignment")
    state["regs"]["rsp"] = pointer(offset)
    state["min_rsp"] = min(state["min_rsp"], offset)


def address(state, base, displacement):
    value = state["regs"][base]
    require(value[0] == "stack_pointer", "non-stack or unresolved memory address")
    return value[1] + displacement


def memory_read(state, offset, pc, control=False):
    require(offset % 8 == 0 and offset >= stack_offset(state), "read below active stack")
    if control:
        require(offset in state["controls"], "unowned control-word read")
    else:
        require(offset + 8 <= 0 and offset not in state["controls"],
                "ordinary read of caller or control word")
    initialized = offset in state["memory"]
    if not initialized:
        require(not control and pc == 0x0b and offset == stack_offset(state),
                "unsupported uninitialized stack read")
        state["memory"][offset] = ("initial_stack", offset)
        state["probe_reads"].append(dict(pc=pc, entry_rsp_offset=offset, bytes=8))
    value = state["memory"][offset]
    state["reads"].append(dict(pc=pc, entry_rsp_offset=offset, bytes=8,
                               initialized=initialized, control=control, value=show(value)))
    return value


def memory_write(state, offset, value, pc, control_kind=None):
    require(offset % 8 == 0 and stack_offset(state) <= offset and offset + 8 <= 0,
            "write outside active allocated stack")
    require(offset not in state["controls"], "overwritten saved register or return word")
    if control_kind is not None:
        state["controls"][offset] = control_kind
    state["memory"][offset] = value
    state["writes"].append(dict(pc=pc, entry_rsp_offset=offset, bytes=8,
                                control_kind=control_kind, value=show(value)))


def pop_control(state, pc, kind):
    offset = stack_offset(state)
    require(state["controls"].get(offset) == kind, "wrong stack control-word kind")
    value = memory_read(state, offset, pc, control=True)
    del state["controls"][offset]
    set_rsp(state, offset + 8)
    return value


def expected_relation(profile):
    args = [("argument", name) for name in profile["arguments"]]
    if profile["slug"] == "linux-data-rlimit":
        finite = ("ult64", args[0], u64(MASK))
        used = ("add64", ("sub64", args[1], args[2]), ("sub64", args[3], args[4]))
        exceeded = ("ugt64", used, args[0])
        leaves = {
            (not_predicate(finite),): u64(0),
            (finite, not_predicate(exceeded)): u64(0),
            (finite, exceeded): u64(M-28),
        }
        fields = dict(finite_predicate=show(finite), used_u64_expression=show(used),
                      exceeded_predicate=show(exceeded),
                      exhaustive_partition=["not F", "F and not G", "F and G"])
    elif profile["slug"] == "linux-mmap-hint":
        page_mask = u64(M-4096)
        floored = ("and64", args[0], page_mask)
        nonzero = ("neq64", floored, u64(0))
        below = ("ult64", floored, args[1])
        rounded = ("and64", ("add64", args[1], u64(4095)), page_mask)
        leaves = {
            (not_predicate(nonzero),): floored,
            (nonzero, not_predicate(below)): floored,
            (nonzero, below): rounded,
        }
        fields = dict(floored_hint_u64_expression=show(floored),
                      nonzero_predicate=show(nonzero),
                      below_minimum_predicate=show(below),
                      rounded_minimum_u64_expression=show(rounded),
                      exhaustive_partition=["not N", "N and not B", "N and B"])
    elif profile["slug"] == "linux-brk-preflight":
        below = ("ult64", args[0], args[1])
        finite = ("ult64", args[5], u64(MASK))
        used = ("add64", ("sub64", args[0], args[2]), ("sub64", args[3], args[4]))
        exceeded = ("ugt64", used, args[5])
        leaves = {
            (below,): u64(0),
            (not_predicate(below), not_predicate(finite)): u64(1),
            (not_predicate(below), finite, not_predicate(exceeded)): u64(1),
            (not_predicate(below), finite, exceeded): u64(0),
        }
        fields = dict(below_minimum_predicate=show(below),
                      finite_predicate=show(finite), used_u64_expression=show(used),
                      exceeded_predicate=show(exceeded),
                      exhaustive_partition=["B", "not B and not F",
                                            "not B and F and not G", "not B and F and G"])
    else:
        raise ValueError("unsupported frozen formula profile")
    return fields, leaves


def symbolic_paths(decoded, profile):
    """Propagate symbolic words; no concrete scalar inputs or native execution."""
    ARGUMENTS = profile["arguments"]
    pending = [initial_state(profile)]
    leaves = []
    while pending:
        state = pending.pop()
        while True:
            pc = state["pc"]
            require(pc in decoded and pc not in state["visited"],
                    "unsupported target, loop, or repeated invocation")
            require(len(state["trace"]) < len(decoded), "unbounded path")
            state["visited"].add(pc)
            row = decoded[pc]
            state["trace"].append(pc)
            op, a = row["op"], row["args"]
            next_pc = pc + row["size"]
            regs = state["regs"]
            if op == "push_rbp":
                set_rsp(state, stack_offset(state)-8)
                memory_write(state, stack_offset(state), regs["rbp"], pc, "saved-rbp")
            elif op == "mov":
                regs[a[0]] = regs[a[1]]
            elif op == "sub_rsp":
                set_rsp(state, stack_offset(state)-a[0])
                state["flags"] = None
            elif op == "load":
                regs[a[0]] = memory_read(state, address(state, a[1], a[2]), pc)
            elif op == "store":
                memory_write(state, address(state, a[0], a[2]), regs[a[1]], pc)
            elif op == "lea":
                target = address(state, a[1], a[2])
                require(stack_offset(state) <= target < 0 and target % 8 == 0,
                        "LEA outside owned stack")
                regs[a[0]] = pointer(target)
            elif op == "const64":
                regs[a[0]] = u64(a[1])
            elif op in ("add", "sub", "and"):
                left, right = regs[a[0]], regs[a[1]]
                require(is_word(left) and is_word(right), "non-word arithmetic")
                regs[a[0]] = (op+"64", left, right)
                # Arithmetic flags are conservatively forgotten. Any later use
                # before a supported CMP/TEST definition is refused.
                state["flags"] = None
            elif op == "cmp":
                left, right = regs[a[0]], regs[a[1]]
                require(is_word(left) and is_word(right), "non-word compare")
                state["flags"] = ("cmp64", left, right)
            elif op in ("setb_al", "seta_al", "setne_al"):
                flags = state["flags"]
                require(flags is not None and flags[0] == "cmp64", "unresolved SETcc flags")
                kind = {"setb_al": "ult64", "seta_al": "ugt64", "setne_al": "neq64"}[op]
                predicate = (kind, flags[1], flags[2])
                # SETcc changes AL only. The old upper bits remain represented
                # until the next instruction explicitly zero-extends AL.
                regs["rax"] = ("partial_low8", regs["rax"], predicate)
            elif op == "movzx_eax_al":
                value = regs["rax"]
                require(value[0] == "partial_low8", "unsupported AL provenance")
                # Zero-extension into EAX also clears RAX[63:32] in long mode.
                regs["rax"] = ("bool64", value[2])
            elif op == "test_self":
                value = regs[a[0]]
                require(value[0] == "bool64", "unsupported TEST value")
                state["flags"] = ("test_bool64", value[1])
            elif op == "jz":
                flags = state["flags"]
                require(flags is not None and flags[0] == "test_bool64",
                        "unresolved conditional branch")
                taken_condition = not_predicate(flags[1])
                for taken, destination, condition in (
                    (True, a[0], taken_condition),
                    (False, next_pc, not_predicate(taken_condition)),
                ):
                    child = copy.deepcopy(state)
                    child["conditions"] += (condition,)
                    child["branches"].append(dict(pc=pc, taken=taken,
                                                   destination=destination,
                                                   condition=show(condition)))
                    child["pc"] = destination
                    pending.append(child)
                break
            elif op == "jmp":
                next_pc = a[0]
            elif op == "call":
                require(pc == profile["call_site"] and a[0] == 0 and not state["call_stack"]
                        and not state["call_records"], "unsupported call graph")
                before = stack_offset(state)
                require((8 + before) % 16 == 0, "SysV pre-CALL stack alignment")
                require(regs["rdi"][0] == regs["rsi"][0] == "stack_pointer",
                        "private argument/output pointers")
                arguments_at, output_at = regs["rdi"][1], regs["rsi"][1]
                transported = [state["memory"].get(arguments_at + 16*i) for i in range(len(ARGUMENTS))]
                require(transported == [("argument", name) for name in ARGUMENTS],
                        "wrapper argument order/width")
                require(arguments_at + 16*len(ARGUMENTS)-8 <= output_at and output_at+8 <= 0,
                        "private argument/output overlap")
                call = dict(pc=pc, target=a[0], return_pc=next_pc, caller_rsp=before,
                            caller_rbp=regs["rbp"], arguments_at=arguments_at,
                            output_at=output_at, arguments=transported)
                state["call_stack"].append(call)
                state["call_records"].append(show(call))
                set_rsp(state, before-8)
                memory_write(state, stack_offset(state), ("code_return", next_pc),
                             pc, "internal-return")
                next_pc = a[0]
            elif op == "leave":
                bp = regs["rbp"]
                require(bp[0] == "stack_pointer"
                        and stack_offset(state) <= bp[1] < 0, "unresolved LEAVE frame")
                set_rsp(state, bp[1])
                regs["rbp"] = pop_control(state, pc, "saved-rbp")
            elif op == "ret":
                if state["call_stack"]:
                    call = state["call_stack"].pop()
                    value = pop_control(state, pc, "internal-return")
                    require(value == ("code_return", call["return_pc"])
                            and stack_offset(state) == call["caller_rsp"]
                            and regs["rbp"] == call["caller_rbp"],
                            "internal CALL/RET ownership")
                    next_pc = value[1]
                else:
                    require(stack_offset(state) == 0, "external RET stack position")
                    value = pop_control(state, pc, "external-return")
                    require(value == ("external_return",)
                            and state["memory"][0] == value
                            and stack_offset(state) == 8 and not state["controls"],
                            "external return ownership")
                    for reg in CALLEE_SAVED:
                        require(regs[reg] == ("initial_register", reg),
                                "callee-saved register changed: " + reg)
                    require(is_word(regs["rax"]), "non-scalar return")
                    state["return"] = regs["rax"]
                    leaves.append(state)
                    break
            else:
                raise ValueError("unsupported semantic operation " + op)
            state["pc"] = next_pc
    formula_fields, expected = expected_relation(profile)
    require(len(leaves) == len(expected) == profile["return_paths"],
            "missing or additional return path")
    actual = {}
    covered = set()
    rows = []
    for state in leaves:
        key = state["conditions"]
        require(key not in actual and key in expected, "unexpected or duplicate path predicate")
        require(state["return"] == expected[key], "machine return differs from frozen formula")
        require(state["probe_reads"] == [dict(pc=0x0b, entry_rsp_offset=-profile["stack_depth"], bytes=8)],
                "unaccounted probe read")
        actual[key] = state["return"]
        covered.update(state["visited"])
        rows.append(dict(conditions=show(list(key)), return_value=show(state["return"]),
                         instruction_offsets=state["trace"],
                         static_instruction_steps=len(state["trace"]),
                         branch_decisions=state["branches"],
                         stack_low_water_offset=state["min_rsp"],
                         external_return_rsp_offset=stack_offset(state),
                         callee_saved_preserved=list(CALLEE_SAVED),
                         static_internal_call_records=state["call_records"],
                         arbitrary_initial_stack_reads=state["probe_reads"],
                         memory_reads=state["reads"], memory_writes=state["writes"]))
    require(actual == expected and covered == set(decoded), "incomplete path/instruction coverage")
    require({state["min_rsp"] for state in leaves} == {-profile["stack_depth"]}, "unexpected stack footprint")
    require({row["pc"] for state in leaves for row in state["branches"]} == set(profile["branch_sites"]),
            "unexpected conditional sites")
    return dict(
        **formula_fields,
        all_formula_paths_match=True, static_return_paths=len(rows),
        decoded_instructions=len(decoded), covered_instructions=len(covered),
        decoded_text_bytes=sum(row["size"] for row in decoded.values()),
        covered_text_bytes=sum(decoded[pc]["size"] for pc in covered),
        condition_branch_sites=profile["branch_sites"],
        static_internal_call_sites=[profile["call_site"]],
        unsupported_instructions=0, unresolved_flags=0, unresolved_addresses=0,
        loops=0, source_or_object_mutations=0,
        bytes_below_entry_rsp=profile["stack_depth"], incoming_return_word_bytes=8,
        footprint_with_incoming_return_word_bytes=profile["stack_depth"]+8,
        actual_external_caller_stack_debt_included=False,
        initial_probe_value_influences_return_or_conditions=False,
        paths=sorted(rows, key=lambda row: len(row["conditions"])))


def disassembly_audit(objdump_path, object_path, decoded, output, ledger):
    tool = Path(objdump_path).resolve()
    read_bound(tool, ledger)
    commands = []
    for label, argv in (
        ("objdump-version", [str(tool), "--version"]),
        ("objdump-text", [str(tool), "-drw", "-Mintel", "--section=.text", str(object_path)]),
    ):
        result = subprocess.run(argv, capture_output=True, timeout=30,
                                env={"PATH": "", "LC_ALL": "C"})
        for suffix, captured in ((".stdout", result.stdout), (".stderr", result.stderr)):
            artifact = output / (label + suffix)
            artifact.write_bytes(captured)
            require(read_bound(artifact, ledger) == captured,
                    "saved objdump output differs from captured bytes")
        commands.append(dict(argv=argv, exit_code=result.returncode,
                             stdout=identity(output / (label+".stdout")),
                             stderr=identity(output / (label+".stderr")),
                             operation="read-only byte inspection; not subject execution"))
        require(result.returncode == 0 and not result.stderr, "objdump inspection failed")
        if label == "objdump-text":
            listing = result.stdout.decode("utf-8")
    parsed = {}
    for line in listing.splitlines():
        match = re.match(r"^\s*([0-9a-f]+):\s*((?:[0-9a-f]{2}\s+)+)\s*(\S.*)$", line)
        if match:
            address_value = int(match.group(1), 16)
            require(address_value not in parsed, "duplicate objdump instruction")
            parsed[address_value] = dict(bytes=bytes.fromhex(match.group(2)).hex(),
                                         assembly=match.group(3).strip())
    require(set(parsed) == set(decoded), "objdump/internal-decoder boundary mismatch")
    for at, row in decoded.items():
        require(parsed[at]["bytes"] == row["bytes"], "objdump byte mismatch")
    return dict(tool=identity(tool), commands=commands,
                all_original_instruction_byte_spans_match=True,
                 instruction_rows=len(parsed), listing=parsed,
                 independent_machine_semantics_validation=False)


PRECONDITION_TEMPLATES = [
    "Ordinary x86-64 long mode and the explicit supported instruction semantics apply; flat normal addressing, DF=0, TF=0, and CET/IBT/shadow-stack enforcement disabled.",
    "No synchronous faults, debug traps, asynchronous interrupts, signals, DMA, or concurrent mutation interfere with this component. This is a conditional ordinary-return relation, not an exception theorem.",
    "The loaded code, if executed later, must equal all {text_bytes} bound original text bytes at a stable canonical code base, without relocation changes, overlap with the stack, or self-modification. This checker never loads it.",
    "Let S be RSP at public entry. S mod 16 = 8, S >= {stack_depth}, and S + 8 <= UINT64_MAX; all addressed stack bytes and code addresses are canonical and do not wrap.",
    "The entire interval [S-{stack_depth},S) is exclusively available readable/writable stack storage; [S,S+8) contains a readable valid caller return address. Initial local stack bytes and callee-saved registers may be arbitrary.",
    "The {arity} full-width unsigned arguments arrive in {argument_registers}. The caller return address is a valid continuation, and the outer caller's own stack debt is outside this component model.",
]
LIMITATIONS = [
    "The Python checker, its narrow opcode decoder, symbolic rules, Python runtime/standard library, and ordinary x86 architectural semantics form the trusted base; they are not verified in a proof assistant.",
    "This checks one exact object and its complete reachable text, not an arbitrary x86 program or generic hostile-ELF verifier.",
    "No subject instruction is run on the host, no subject library is loaded, and no compiler or linker is invoked by this checker. Static paths are not observed native executions.",
    "It does not prove loader behavior, actual stack accessibility, hardware exception delivery, interrupt/CET behavior, complete kernel caller stacks, or architectural syscall entry/return.",
    "The function relates supplied scalar values only; process resource-limit or mmap-minimum custody, Linux task state, brk/mmap integration, physical memory operations, and full Linux compatibility remain outside scope.",
    "Ordinary arithmetic flags not needed for a supported branch are conservatively forgotten. A later use of an unresolved flag fails; callee-saved state and DF preservation are enforced by the exact supported opcode set.",
]


def public_instruction(row):
    result = dict(row)
    result["args"] = list(result["args"])
    if row["op"] == "const64":
        result["args"][1] = "0x%016x" % row["args"][1]
    return result


def wrapper_source(profile, core_sha256):
    return "#!/usr/bin/env python3\n\"\"\"Run only pinned Python analysis bytes; never execute a subject.\"\"\"\nimport hashlib\nfrom pathlib import Path\n\nCORE_SHA256 = \"__CORE_SHA256__\"\nanalysis_source = Path(__file__).resolve().with_name(\"hia_linux_scalar_machine.py\")\nanalysis_bytes = analysis_source.read_bytes()\nif hashlib.sha256(analysis_bytes).hexdigest() != CORE_SHA256:\n    raise SystemExit(\"Analysis-core source hash mismatch.\")\nanalysis_globals = {\n    \"__file__\": str(analysis_source),\n    \"__name__\": \"hia_linux_scalar_machine_verified\",\n}\nexec(compile(analysis_bytes, str(analysis_source), \"exec\",\n             flags=0, dont_inherit=True, optimize=0), analysis_globals)\n\nif __name__ == \"__main__\":\n    raise SystemExit(analysis_globals[\"main\"](\n        \"__PROFILE__\", Path(__file__), analysis_bytes))\n".replace("__PROFILE__", profile["slug"]).replace("__CORE_SHA256__", core_sha256)


def main(profile_name, checker_path, verified_core_bytes):
    require(profile_name in PROFILES, "unknown fixed component profile")
    require(type(verified_core_bytes) is bytes, "immutable verified analysis bytes required")
    profile = copy.deepcopy(PROFILES[profile_name])
    SCHEMA = profile["schema"]
    arity = len(profile["arguments"])
    preconditions = [item.format(text_bytes=profile["text_bytes"],
                                  stack_depth=profile["stack_depth"], arity=arity,
                                  argument_registers=", ".join(
                                      reg.upper() for reg in ARG_REGS[:arity]))
                     for item in PRECONDITION_TEMPLATES]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ci-report", type=Path, required=True)
    parser.add_argument("--local-report", type=Path, required=True)
    parser.add_argument("--objdump", type=Path, default=Path(shutil.which("objdump") or "/missing-objdump"))
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--ci-archive", type=Path,
                        help="optional retained CI ZIP; every component member must match")
    args = parser.parse_args()
    ci = args.ci_report.resolve()
    local = args.local_report.resolve()
    output = args.output.resolve()
    require(ci != local, "two independent retained receipts are required")
    require(not output.exists(), "fresh output directory required")
    for root in (ci.parent, local.parent):
        require(not output.is_relative_to(root) and not root.is_relative_to(output),
                "output must not overlap an input tree")
    output.mkdir(parents=True)
    ledger = {}
    report = dict(schema=SCHEMA, status="FAIL", scope="exact-original-object-static-symbolic-relation",
                  compiler_invocations=0, linker_invocations=0,
                  subject_entries_executed=0, native_libraries_loaded=0,
                  guest_executions=0, runtime_activation=False,
                  native_execution_semantics_observed=False,
                  formally_verified_checker_or_full_x86_model=False)
    try:
        core_path = Path(__file__).resolve()
        require(read_bound(core_path, ledger) == verified_core_bytes,
                "executed analysis bytes differ from the source file")
        core_sha256 = sha(verified_core_bytes)
        checker_path = Path(checker_path).resolve()
        require(checker_path.name == profile["wrapper"]
                and checker_path.parent == core_path.parent, "fixed wrapper location")
        require(read_bound(checker_path, ledger) == wrapper_source(profile, core_sha256).encode(),
                "fixed wrapper source differs")
        read_bound(Path(sys.executable), ledger)
        ci_object, ci_receipt = verify_inventory(ci, ledger, profile)
        local_object, local_receipt = verify_inventory(local, ledger, profile)
        require(ci_object == local_object, "CI/local original objects differ")
        text, binding = parse_object(ci_object, profile)
        decoded = decode(text, profile)
        audit = disassembly_audit(args.objdump, ci.parent / "original.o", decoded, output, ledger)
        relation = symbolic_paths(decoded, profile)
        archive_binding = (verify_archive(args.ci_archive, ci, profile, ledger)
                           if args.ci_archive else None)
        for path, before in ledger.items():
            require(identity(path) == before, "input/tool changed during analysis: " + path)
        report.update(
            status="PASS", statement=(
                f"For all {arity} u64 inputs and arbitrary initial local stack/callee-saved state "
                "satisfying the explicit preconditions, every modeled ordinary-return path "
                "returns the frozen formula in full RAX, preserves caller-owned callee-saved "
                "registers and its return address, and confines writes to allocated local stack."),
            method="Strict byte decoding, symbolic register/stack propagation, exhaustive finite branch partition, exact expression identity; no concrete input sampling or SMT oracle.",
            original_objects_identical=True, ci_receipt=ci_receipt, local_receipt=local_receipt,
            object_binding=binding, original_complete_text_hex=text.hex(),
            instruction_decoding=[public_instruction(row) for row in decoded.values()],
            disassembly_audit=audit, relation=relation,
            preconditions=preconditions, limitations=LIMITATIONS,
            python_runtime=dict(executable=identity(Path(sys.executable)), version=sys.version),
            checker=identity(checker_path), analysis_core=identity(core_path),
            analysis_core_loading=dict(
                method="pinned immutable Python source bytes, directly compiled and executed",
                source_bytes=len(verified_core_bytes), source_sha256=core_sha256,
                core_bytecode_cache_lookup=False, python_analysis_source_compilations=1,
                verified_buffer_matches_source_file=True),
            component=profile["slug"], ci_archive_binding=archive_binding,
            all_inputs_and_tools_reread_unchanged=True,
             saved_disassembly_outputs_reread_unchanged=True,
            input_tool_inventory=list(ledger.values()),
            native_prelink_entries_executed=0, physical_effects_qualified=False,
            full_runtime_stack_qualified=False, full_linux_acceptance=False)
    except Exception as error:
        report.update(error_type=type(error).__name__, error=str(error),
                      input_tool_inventory=list(ledger.values()),
                      preconditions=preconditions, limitations=LIMITATIONS)
    raw = (json.dumps(report, indent=2, sort_keys=True) + "\n").encode()
    report_path = output / "report.json"
    try:
        report_path.write_bytes(raw)
        require(report_path.read_bytes() == raw, "saved report differs from serialized bytes")
    except Exception as error:
        cleanup_error = None
        try:
            report_path.unlink(missing_ok=True)
        except Exception as cleanup:
            cleanup_error = str(cleanup)
        print(json.dumps(dict(status="FAIL", schema=SCHEMA,
                              report=str(report_path), report_bytes_reread_identical=False,
                              error_type=type(error).__name__, error=str(error),
                              unverified_report_cleanup_error=cleanup_error,
                              subject_entries_executed=0), sort_keys=True))
        return 1
    print(json.dumps(dict(
        status=report["status"], schema=SCHEMA,
        report=str(output / "report.json"), report_sha256=sha(raw),
         report_bytes_reread_identical=True,
        covered_text_bytes=report.get("relation", {}).get("covered_text_bytes"),
        covered_instructions=report.get("relation", {}).get("covered_instructions"),
        static_return_paths=report.get("relation", {}).get("static_return_paths"),
        subject_entries_executed=0, error=report.get("error")), sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit("Use a fixed component wrapper; this module has no direct CLI.")
