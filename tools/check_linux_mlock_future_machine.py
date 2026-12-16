#!/usr/bin/env python3
"""Closed static relation for the exact original Linux mlock-future object.

Reads retained ordinary files and objdump byte listings. Never loads a subject
library, calls an object entry, compiles HIA, links, or runs a guest. The shared
scalar model is immutable; only its pure file/stack/disassembly helpers are used.
This Python checker is a trusted finite model, not a formal proof of x86.
"""
import argparse
import copy
import hashlib
import json
from pathlib import Path, PurePosixPath
import shutil
import struct
import sys

sys.dont_write_bytecode = True
if sys.flags.optimize:
    raise SystemExit("Run the checker without Python optimization")
CHECKER_PATH = Path(__file__).resolve()
if CHECKER_PATH.name != "check_linux_mlock_future_machine.py" or not CHECKER_PATH.is_file():
    raise SystemExit("Fixed checker source filename required")
CHECKER_BYTES = CHECKER_PATH.read_bytes()
CORE_PATH = CHECKER_PATH.parent / "hia_linux_scalar_machine.py"
CORE_SHA256 = "a9325953ea558519cabf0bbeaca87fa2fbc097cd9c75fcf850642dbb9dd6a8e2"
CORE_GIT_BLOB = "7e98daf8b3cde83c59f76d150f78b10fac9058ff"
if CORE_PATH.is_symlink() or not CORE_PATH.is_file():
    raise SystemExit("Fixed regular shared source file required")
CORE_BYTES = CORE_PATH.read_bytes()
if (len(CORE_BYTES) != 51039
        or hashlib.sha256(CORE_BYTES).hexdigest() != CORE_SHA256
        or hashlib.sha1(b"blob " + str(len(CORE_BYTES)).encode()
                        + b"\0" + CORE_BYTES).hexdigest() != CORE_GIT_BLOB):
    raise SystemExit("Frozen shared analysis source differs")
_core = {"__name__": "_fixed_hia_mlock_analysis_core", "__file__": str(CORE_PATH)}
exec(compile(CORE_BYTES, str(CORE_PATH), "exec", dont_inherit=True, optimize=0), _core)
for _name in (
    "require", "sha", "git_blob", "identity", "read_bound", "verify_archive",
    "u64", "pointer", "not_predicate", "show", "initial_state", "stack_offset",
    "set_rsp", "address", "memory_read", "memory_write", "pop_control",
    "disassembly_audit", "public_instruction",
):
    globals()[_name] = _core[_name]

M = 1 << 64
MASK = M - 1
REGISTERS = _core["REGISTERS"]
CALLEE_SAVED = _core["CALLEE_SAVED"]
ARG_REGS = _core["ARG_REGS"]
COMPILER_SHA256 = _core["COMPILER_SHA256"]
LOCK_SHA256 = _core["LOCK_SHA256"]

PROFILE = json.loads(r'''{
  "slug": "linux-mlock-future",
  "schema": "heptakernel.linux-mlock-future-machine-relation.v1",
  "compile_schema": "heptakernel.linux-mlock-future-compile.v1",
  "wrapper": "check_linux_mlock_future_machine.py",
  "export": "native_linux_mlock_future_ok",
  "arguments": [
    "is_vma_locked",
    "cap_ipc_lock",
    "bytes",
    "locked_vm_pages",
    "memlock_soft_bytes"
  ],
  "object_bytes": 2144,
  "object_sha256": "5ecad57efa7d635fec1e5b4830420c86a9babcc4302a820619ae012da45fc07e",
  "text_bytes": 1035,
  "text_sha256": "627240f21ace9a05bdbc7495a97addff235562d6cd3036e33f26395cb65e0a8a",
  "abi_bytes_sha256": "4e89c8dd964fa21932e4201383bfd9fdaa971a7f640f2fd58ce445cc4e4520be",
  "metadata_effects": 8,
  "source_bytes": 1860,
  "source_sha256": "52e150669185d41dfeb4a46dd00dfc7b46ec77d5c6668909e4d2dda2075cd809",
  "abi_path": "compatibility/linux-mlock-future-abi.json",
  "proof_path": "compatibility/linux-mlock-future-static-proof.json",
  "source_pins": {
    "tools/author_linux_mlock_future.py": {
      "bytes": 49672,
      "sha256": "9ec79ff277974c5b37d195d2f99833ffe06d45ea853189ec866a54b4b5e160df",
      "git_blob": "507618b6412ce0081324a4c90c2ead9b7518e648"
    },
    "src/linux_mlock_future.hepta": {
      "bytes": 1860,
      "sha256": "52e150669185d41dfeb4a46dd00dfc7b46ec77d5c6668909e4d2dda2075cd809",
      "git_blob": "9f4291f389b4ef43ab6adf2f95141641c8c5fd92"
    },
    "compatibility/linux-mlock-future-abi.json": {
      "bytes": 11652,
      "sha256": "02aded105f117c9abf550244f9dffff2fdb99c1100f4f18d1dc058cf1b35b77f",
      "git_blob": "7f3818b1039315042cb05cd51270f3a2cfcb6116"
    },
    "compatibility/linux-mlock-future-static-proof.json": {
      "bytes": 12502,
      "sha256": "d1de90ec9da0e50e72d9556ed962fd8b04b8b55e975357e8a2ee5402f31ed56f",
      "git_blob": "1c0fd09525f097a8171c3f091ad39184739331cd"
    },
    "docs/linux-mlock-future.md": {
      "bytes": 8484,
      "sha256": "24f977d7b53248361ac36dd798df3d149da27e2d6757215ee824cc8a57947f1d",
      "git_blob": "896bd79ab836f939fb243b4a7a4d64818163548f"
    }
  },
  "entry": 946,
  "instructions": 177,
  "branch_sites": [
    207,
    420,
    605,
    740,
    796,
    850
  ],
  "symbolic_branch_sites": [
    207,
    420,
    605,
    850
  ],
  "constant_branch_sites": [
    740,
    796
  ],
  "call_site": 1021,
  "stack_depth": 1272,
  "archive_prefix": "build/linux-mlock-future-native/",
  "return_paths": 5,
  "trap_guards": [
    {
      "compare": 736,
      "branch": 740,
      "trap": 742,
      "shift": 744
    },
    {
      "compare": 792,
      "branch": 796,
      "trap": 798,
      "shift": 800
    }
  ],
  "local_report_pin": {
    "bytes": 68470,
    "sha256": "8c9b30764b2c80514cfb3b0732078ce681a90c0ef562b45e62d5e02f2709d1c6",
    "git_blob": "8207f9e94852acf72c88ee6336bb04c3bac4a92c"
  },
  "ci_report_pin": {
    "bytes": 62276,
    "sha256": "1a1f0dc21188819b3fed226e03eb8a0eda0c8c43c15aad75f4f9a62cab9dc71c",
    "git_blob": "28dcd1215fa70b35ef36300b7741d1ec633cb74b"
  },
  "ci_final_receipt_pin": {
    "bytes": 6129,
    "sha256": "787a934d6d8aa399e8658ac8dd57318d897c72252c1a1b56ae839d87a913537d",
    "git_blob": "390c4cb12598cfc285b02e8e5b8ca9a575dc42d5"
  },
  "ci_source_commit": "5498375da09c73e02b05763a8b3d3854b6f63912",
  "ci_run": 49789504048,
  "ci_job": 153393151069,
  "ci_archive_pin": {
    "bytes": 14417659,
    "sha256": "13a61c8c986778ea7a58c43fa69c908fb6ff0e44c1aa7bd925bcf69a4f1d3b8d"
  }
}''')


def check_pin(raw, pin, label):
    require(len(raw) == pin["bytes"] and sha(raw) == pin["sha256"],
            label + " byte identity")
    if "git_blob" in pin:
        require(git_blob(raw) == pin["git_blob"], label + " Git identity")


def verify_ci_final_receipt(path, ci_report_path, ledger, profile):
    raw = read_bound(path, ledger)
    check_pin(raw, profile["ci_final_receipt_pin"], "official CI final receipt")
    receipt = json.loads(raw)
    require(receipt["schema"] == "heptakernel.linux-mlock-future-compile-ci.v1"
            and receipt["status"] == "PASS"
            and receipt["source_commit"] == profile["ci_source_commit"],
            "official CI result/source binding")
    check_pin(read_bound(ci_report_path, ledger), receipt["build_report"],
              "official CI to original build receipt")
    require(receipt["source_inputs"] == 13 and receipt["compiler_inputs"] == 26
            and receipt["saved_artifacts"] == 50
            and receipt["native_compilations"] == 2
            and receipt["static_link_invocations"] == 1
            and receipt["complete_inventory_reread"] is True
            and receipt["strict_clean_git_tree"] is True,
            "official CI qualification counts")
    require(receipt["subject_entries_executed"] == receipt["guest_executions"]
            == receipt["native_libraries_loaded"]
            == receipt["native_prelink_entries_executed"]
            == receipt["privileged_executions"] == 0,
            "official CI compile-only scope")
    require(receipt["runtime_activation"] is False
            and receipt["runtime_qualified"] is False
            and receipt["full_runtime_stack_qualified"] is False
            and receipt["syscall_12_qualified"] is False
            and receipt["native_trap_behavior_qualified"] is False,
            "official CI qualification boundary")
    require(receipt["original_object"]["sha256"] == profile["object_sha256"]
            and receipt["metadata"]["effects"] == 8
            and receipt["metadata"]["parameters"] == [1] * 5
            and receipt["metadata"]["result"] == 1, "official CI scalar ABI")
    return dict(receipt=identity(path), source_commit=receipt["source_commit"],
                retained_github_run=profile["ci_run"], retained_github_job=profile["ci_job"],
                run_metadata_from_frozen_parent_audit=True,
                live_github_query_performed=False, original_native_compilations=2,
                subject_entries_executed=0)


def reread_inventory_members(report_path):
    report_path = Path(report_path).resolve()
    report = json.loads(report_path.read_bytes())
    root = report_path.parent
    actual = {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()}
    require(actual == set(report["artifact_inventory"]) | set(report["artifact_inventory_excludes"]),
            "artifact tree member set changed during analysis")



def verify_inventory(report_path, ledger, profile, receipt_kind):
    EXPORT = profile["export"]
    SOURCE_PINS = profile["source_pins"]
    SOURCE_SHA256 = profile["source_sha256"]
    TEXT_SHA256 = profile["text_sha256"]
    TEXT_BYTES = profile["text_bytes"]
    OBJECT_SHA256 = profile["object_sha256"]
    arity = len(profile["arguments"])
    report_path = Path(report_path).resolve()
    root = report_path.parent
    require(receipt_kind in ("ci", "local"), "fixed receipt role")
    report_raw = read_bound(report_path, ledger)
    check_pin(report_raw, profile[receipt_kind + "_report_pin"], receipt_kind + " original receipt")
    report = json.loads(report_raw)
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
            and abi["result"] == "u64" and abi["effects"] == ["trap"]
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
    require(struct.unpack_from("<QQQQQ", rec) == (2, len(EXPORT), arity, 1, 8),
            "metadata kind/name/arity/result/effects")
    require(struct.unpack_from("<16Q", rec, 40) == (1,)*arity+(0,)*(16-arity)
            and rec[168:296] == EXPORT.encode()+b"\0"*(128-len(EXPORT))
            and struct.unpack_from("<QQQ", rec, 296) == (2, 0, 0), "metadata binding")
    return text, dict(object_bytes=len(raw), object_sha256=sha(raw),
                      text_bytes=len(text), text_sha256=sha(text), entry_offset=ENTRY,
                      export_bytes=TEXT_BYTES-ENTRY, metadata_sha256=sha(meta),
                      metadata_bytes=len(meta), metadata_effects=8,
                      metadata_parameter_words=arity, external_relocations=0, imports=0)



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
        (b"\x0f\x96\xc0", "setbe_al", ()),
        (b"\x0f\x94\xc0", "sete_al", ()),
        (b"\x48\x83\xe0\x01", "and_imm1", ("rax",)),
        (b"\x48\x83\xf9\x40", "cmp_imm64", ("rcx", 64)),
        (b"\x48\xd3\xe8", "shr_cl", ("rax", "rcx")),
        (b"\x0f\x0b", "ud2", ()),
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
        if op is None and text.startswith(b"\x72", at):
            require(at+2 <= len(text), "truncated JB rel8")
            size, op = 2, "jb"
            args = (at+size+struct.unpack_from("<b", text, at+1)[0],)
        require(op is not None, "unsupported instruction at " + hex(at))
        decoded[at] = dict(pc=at, bytes=text[at:at+size].hex(), size=size, op=op, args=args)
        at += size
    require(at == len(text) and len(decoded) == profile["instructions"], "incomplete instruction decoding")
    for row in decoded.values():
        if row["op"] in ("call", "jmp", "jz", "jb"):
            require(row["args"][0] in decoded, "target is not an instruction boundary")
    require([pc for pc, row in decoded.items() if row["op"] in ("jz", "jb")]
            == profile["branch_sites"], "fixed conditional sites")
    require([pc for pc, row in decoded.items() if row["op"] == "ud2"]
            == [guard["trap"] for guard in profile["trap_guards"]], "fixed trap sites")
    require([pc for pc, row in decoded.items() if row["op"] == "shr_cl"]
            == [guard["shift"] for guard in profile["trap_guards"]], "fixed shift sites")
    return decoded



def is_word(value):
    return value[0] in ("u64", "argument", "initial_register", "initial_stack",
                        "add64", "sub64", "and64", "bool64", "shr64")


def expected_relation(profile):
    require(profile == PROFILE, "only the frozen mlock relation is admitted")
    a = [("argument", name) for name in profile["arguments"]]
    valid = ("and_bool", ("ule64", a[0], u64(1)), ("ule64", a[1], u64(1)))
    unlocked = ("eq64", a[0], u64(0))
    capable = ("eq64", a[1], u64(1))
    requested = ("shr64", a[2], u64(12))
    pages = ("add64", requested, a[3])
    limit = ("shr64", a[4], u64(12))
    within = ("ule64", pages, limit)
    leaves = {
        (not_predicate(valid),): u64(0),
        (valid, unlocked): u64(1),
        (valid, not_predicate(unlocked), capable): u64(1),
        (valid, not_predicate(unlocked), not_predicate(capable), within): u64(1),
        (valid, not_predicate(unlocked), not_predicate(capable), not_predicate(within)): u64(0),
    }
    fields = dict(
        valid_fact_encoding_predicate=show(valid),
        unlocked_predicate=show(unlocked), capability_predicate=show(capable),
        requested_pages_expression=show(requested),
        pages_after_modulo64_addition=show(pages), limit_pages_expression=show(limit),
        within_page_budget_predicate=show(within),
        exhaustive_partition=["not V", "V and U", "V and not U and C",
                              "V and not U and not C and W",
                              "V and not U and not C and not W"],
        partition_argument="Repeated Boolean bisection on V, then U, then C, then W is exhaustive and pairwise disjoint for all five u64 input words.",
        semantic_domain="unsigned 64-bit words; logical right shift by literal 12; addition modulo 2**64",
        boolean_fact_encoding_validation_only=True,
        capability_or_VM_LOCKED_authentication_performed=False,
        infinity_shortcut=False)
    return fields, leaves


def prove_unreachable_traps(decoded, constant_witnesses, profile):
    """Only fixed UD2 nodes with complete CFG and propagated CMP evidence qualify."""
    incoming = {pc: set() for pc in decoded}
    for pc, row in decoded.items():
        op, args = row["op"], row["args"]
        following = pc + row["size"]
        if op in ("ret", "ud2"):
            successors = []
        elif op == "jmp":
            successors = [args[0]]
        elif op in ("jz", "jb", "call"):
            successors = [args[0], following]
        else:
            successors = [following]
        for target in successors:
            require(target in decoded, "CFG edge is not an instruction boundary")
            incoming[target].add(pc)
    require(profile["entry"] not in {g["trap"] for g in profile["trap_guards"]},
            "public entry is a trap")
    observed = {}
    for witness in constant_witnesses:
        pc = witness["pc"]
        if pc in observed:
            require(observed[pc] == witness, "inconsistent constant-branch evidence")
        observed[pc] = witness
    require(set(observed) == set(profile["constant_branch_sites"]),
            "every checked-shift guard needs propagated evidence")
    proofs = []
    for guard in profile["trap_guards"]:
        compare, branch, trap, shift = (guard[k] for k in ("compare", "branch", "trap", "shift"))
        require(decoded[compare]["op"] == "cmp_imm64"
                and decoded[compare]["args"] == ("rcx", 64)
                and compare + decoded[compare]["size"] == branch,
                "fixed checked-shift compare")
        require(decoded[branch]["op"] == "jb" and decoded[branch]["args"] == (shift,)
                and branch + decoded[branch]["size"] == trap,
                "fixed unsigned guard and fallthrough")
        require(decoded[trap]["op"] == "ud2" and decoded[trap]["bytes"] == "0f0b"
                and trap + decoded[trap]["size"] == shift
                and decoded[shift]["op"] == "shr_cl", "fixed trap/shift boundary")
        require(incoming[trap] == {branch}, "another CFG edge can enter UD2")
        witness = observed[branch]
        require(witness == dict(pc=branch, taken=True, destination=shift,
                                comparison="unsigned 64-bit 12 < 64",
                                lhs_u64=12, rhs_u64=64, carry_flag=True,
                                source="symbolically propagated CMP operands"),
                "guard was not established from live symbolic operands")
        proofs.append(dict(pc=trap, bytes=decoded[trap]["bytes"], instruction="UD2",
                           unique_incoming_branch=branch, compare_site=compare,
                           incoming_edge="JB fallthrough only",
                           guard_witness=witness,
                           reason="CMP establishes CF=1 from propagated unsigned 12 < 64; JB takes the shift edge, so the only UD2 incoming edge is infeasible.",
                           reached_by_ordinary_paths=False))
    return proofs



def symbolic_paths(decoded, profile):
    """Propagate symbolic words; no concrete scalar inputs or native execution."""
    ARGUMENTS = profile["arguments"]
    first = initial_state(profile)
    first["constant_branches"] = []
    pending = [first]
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
                if op == "and" and left[0] == right[0] == "bool64":
                    # Both complete words are 0 or 1, so bitwise AND is conjunction.
                    regs[a[0]] = ("bool64", ("and_bool", left[1], right[1]))
                else:
                    regs[a[0]] = (op+"64", left, right)
                # Arithmetic flags are conservatively forgotten. Any later use
                # before a supported CMP/TEST definition is refused.
                state["flags"] = None
            elif op == "and_imm1":
                value = regs[a[0]]
                require(value[0] == "bool64", "AND 1 requires a proven full-width Boolean")
                regs[a[0]] = value
                state["flags"] = None
            elif op == "cmp_imm64":
                left = regs[a[0]]
                require(is_word(left), "non-word immediate compare")
                state["flags"] = ("cmp64", left, u64(a[1]))
            elif op == "shr_cl":
                left, count = regs[a[0]], regs[a[1]]
                require(is_word(left) and count == u64(12),
                        "logical shift requires propagated full RCX = 12")
                # In 64-bit mode CL is masked with 63. Here 12 & 63 = 12.
                # OF is undefined for this count and is never consumed below.
                regs[a[0]] = ("shr64", left, u64(12))
                state["flags"] = None
            elif op == "cmp":
                left, right = regs[a[0]], regs[a[1]]
                require(is_word(left) and is_word(right), "non-word compare")
                state["flags"] = ("cmp64", left, right)
            elif op in ("setb_al", "seta_al", "setne_al", "setbe_al", "sete_al"):
                flags = state["flags"]
                require(flags is not None and flags[0] == "cmp64", "unresolved SETcc flags")
                kind = {"setb_al": "ult64", "seta_al": "ugt64", "setne_al": "neq64",
                        "setbe_al": "ule64", "sete_al": "eq64"}[op]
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
            elif op == "jb":
                flags = state["flags"]
                require(pc in profile["constant_branch_sites"]
                        and flags == ("cmp64", u64(12), u64(64)),
                        "checked-shift branch lacks constant propagated flags")
                require(12 < 64, "fixed unsigned shift bound")
                state["constant_branches"].append(
                    dict(pc=pc, taken=True, destination=a[0],
                         comparison="unsigned 64-bit 12 < 64",
                         lhs_u64=12, rhs_u64=64, carry_flag=True,
                         source="symbolically propagated CMP operands"))
                next_pc = a[0]
            elif op == "ud2":
                raise ValueError("a checked-shift trap is reachable in the model")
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
                         constant_checked_shift_branches=state["constant_branches"],
                         stack_low_water_offset=state["min_rsp"],
                         external_return_rsp_offset=stack_offset(state),
                         callee_saved_preserved=list(CALLEE_SAVED),
                         static_internal_call_records=state["call_records"],
                         arbitrary_initial_stack_reads=state["probe_reads"],
                         memory_reads=state["reads"], memory_writes=state["writes"]))
    witnesses = [item for state in leaves for item in state["constant_branches"]]
    trap_proofs = prove_unreachable_traps(decoded, witnesses, profile)
    unreachable = {item["pc"] for item in trap_proofs}
    require(actual == expected and not (covered & unreachable)
            and covered | unreachable == set(decoded), "incomplete classified text coverage")
    require(len(covered) == 175 and len(unreachable) == 2
            and sum(decoded[pc]["size"] for pc in covered) == 1031
            and sum(decoded[pc]["size"] for pc in unreachable) == 4,
            "unexpected reachable/unreachable partition")
    require({state["min_rsp"] for state in leaves} == {-profile["stack_depth"]}, "unexpected stack footprint")
    require({row["pc"] for state in leaves for row in state["branches"]} == set(profile["symbolic_branch_sites"]),
            "unexpected conditional sites")
    return dict(
        **formula_fields,
        all_formula_paths_match=True, static_return_paths=len(rows),
        decoded_instructions=len(decoded), covered_instructions=len(covered),
        decoded_text_bytes=sum(row["size"] for row in decoded.values()),
        covered_text_bytes=sum(decoded[pc]["size"] for pc in covered),
        reachable_instructions=len(covered),
        proven_unreachable_instructions=len(unreachable),
        proven_unreachable_text_bytes=sum(decoded[pc]["size"] for pc in unreachable),
        total_accounted_instructions=len(covered | unreachable),
        total_accounted_text_bytes=sum(decoded[pc]["size"] for pc in covered | unreachable),
        all_decoded_instructions_accounted_for=True,
        all_decoded_instructions_reachable=False,
        unreachable_trap_proofs=trap_proofs,
        fixed_shift_count_traps_unreachable_in_model=True,
        native_trap_behavior_observed=False,
        condition_branch_sites=profile["symbolic_branch_sites"],
        constant_unsigned_guard_sites=profile["constant_branch_sites"],
        static_internal_call_sites=[profile["call_site"]],
        unsupported_instructions=0, unresolved_flags=0, unresolved_addresses=0,
        loops=0, source_or_object_mutations=0,
        bytes_below_entry_rsp=profile["stack_depth"], incoming_return_word_bytes=8,
        footprint_with_incoming_return_word_bytes=profile["stack_depth"]+8,
        actual_external_caller_stack_debt_included=False,
        initial_probe_value_influences_return_or_conditions=False,
        paths=sorted(rows, key=lambda row: len(row["conditions"])))



PRECONDITIONS = [
    "Ordinary x86-64 long mode with the stated instruction semantics, normal flat addressing, DF=0, TF=0, and CET/IBT/shadow-stack enforcement disabled.",
    "If executed later, all 1035 loaded text bytes must equal the bound object at a stable canonical code base, without relocation changes, stack overlap, or concurrent modification. This checker never loads the object.",
    "Let S be RSP at public entry. S mod 16 = 8, S >= 1272, and S + 8 <= UINT64_MAX. Code and addressed stack locations are canonical and address arithmetic does not wrap.",
    "The interval [S-1272,S) is exclusively available readable/writable normal stack storage; [S,S+8) holds a readable valid caller return address. Initial local stack contents and callee-saved registers may be arbitrary.",
    "The five full-width unsigned words arrive in RDI, RSI, RDX, RCX, R8. The caller return address is a valid continuation; the outer caller's stack use is outside this component relation.",
    "No asynchronous interrupt, signal, debug event, DMA, or concurrent memory mutation interferes. Ordinary stack/code accesses meet the preceding validity assumptions. UD2 unreachability is derived from propagated guard operands, not assumed as an exception precondition.",
]
LIMITATIONS = [
    "The Python checker, its exact opcode decoder and symbolic rules, the Python runtime/standard library, and the stated x86 architectural semantics are trusted; no proof assistant or full CPU model is claimed.",
    "This is one fixed original object. All 177 instructions and 1035 bytes are accounted for as 175 reachable ordinary instructions (1031 bytes) plus two proven-unreachable UD2 instructions (4 bytes). It is not a generic ELF or arbitrary-program verifier.",
    "No subject instruction is executed, no subject library is loaded, and no HIA compiler, linker, native prelink entry, or guest is invoked. Objdump checks original bytes and instruction boundaries only, not the independent semantic model.",
    "The relation does not qualify actual stack mapping, loader behavior, interrupt or hardware exception delivery, native trap behavior, complete kernel caller stacks, architectural syscall entry/return, or full Linux acceptance.",
    "The first two words are validated as 0/1 encodings only. The caller must independently authenticate capability and VM_LOCKED facts and own the process/MM resource-limit snapshot. This component performs no authorization, ownership, accounting update, address reservation, page population, or syscall integration.",
    "Only flags required by supported CMP/SETcc/TEST/Jcc sequences are retained. The two SHR counts must propagate as full RCX=12; CL masking is therefore 12 & 63 = 12. Their undefined OF is forgotten and cannot be consumed by any admitted path.",
    "An optional ZIP comparison binds all 51 selected component members to the original CI tree, not semantic qualification of every member elsewhere in the archive.",
]
INTEL_REFERENCES = [
    dict(document="Intel SDM Volume 2A, revision 088, June 2025",
         url="https://cdrdv2-public.intel.com/858446/253666-088-sdm-vol-2a.pdf",
         rules=["CMP unsigned flags", "JB rel8 tests CF", "AND immediate sign extension and bitwise result"]),
    dict(document="Intel SDM Volume 2B, revision 088, June 2025",
         url="https://cdrdv2-public.intel.com/858447/253667-088-sdm-vol-2b.pdf",
         rules=["SETBE tests CF or ZF; SETE tests ZF", "SHR RAX,CL masks count to six bits and shifts logically", "UD2 raises invalid-opcode exception"]),
]



def main():
    profile = copy.deepcopy(PROFILE)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ci-report", type=Path, required=True,
                        help="fixed original CI build report; final CI receipt must be its fixed sibling")
    parser.add_argument("--local-report", type=Path, required=True)
    parser.add_argument("--objdump", type=Path,
                        default=Path(shutil.which("objdump") or "/missing-objdump"))
    parser.add_argument("--ci-archive", type=Path,
                        help="optional fixed retained ZIP; all 51 component members must match")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    ci, local, output = args.ci_report.resolve(), args.local_report.resolve(), args.output.resolve()
    ci_final = ci.parent.parent / "linux-mlock-future-ci/report.json"
    require(ci != local, "independent retained CI/local receipt roles are required")
    require(not output.exists(), "fresh output directory required")
    for root in (ci.parent, local.parent, ci_final.parent):
        require(not output.is_relative_to(root) and not root.is_relative_to(output),
                "output must not overlap an input tree")
    output.mkdir(parents=True)
    ledger = {}
    report = dict(
        schema=profile["schema"], status="FAIL",
        scope="exact-original-effect-8-object-static-symbolic-relation",
        compiler_invocations=0, linker_invocations=0,
        subject_entries_executed=0, native_libraries_loaded=0,
        native_prelink_entries_executed=0, guest_executions=0,
        runtime_activation=False, native_execution_semantics_observed=False,
        formally_verified_checker_or_full_x86_model=False)
    try:
        require(read_bound(CHECKER_PATH, ledger) == CHECKER_BYTES,
                "checker source changed after entry")
        require(read_bound(CORE_PATH, ledger) == CORE_BYTES,
                "executed shared Python bytes differ from the source file")
        check_pin(CORE_BYTES, dict(bytes=51039, sha256=CORE_SHA256, git_blob=CORE_GIT_BLOB),
                  "unchanged shared analysis core")
        read_bound(Path(sys.executable), ledger)
        ci_object, ci_receipt = verify_inventory(ci, ledger, profile, "ci")
        local_object, local_receipt = verify_inventory(local, ledger, profile, "local")
        official_ci = verify_ci_final_receipt(ci_final, ci, ledger, profile)
        require(ci_object == local_object, "CI/local original objects differ")
        text, binding = parse_object(ci_object, profile)
        decoded = decode(text, profile)
        objdump_path = args.objdump.resolve()
        check_pin(read_bound(objdump_path, ledger), dict(
            bytes=396336,
            sha256="96afb8521834982d0e711b5d6e9785252bf82129fb0106b93a6bd54d83fae11f",
            git_blob="adf9d6cfa9d6d590a505ed5f842327a0b0a90209"),
            "fixed read-only objdump tool")
        audit = disassembly_audit(objdump_path, ci.parent / "original.o", decoded, output, ledger)
        relation = symbolic_paths(decoded, profile)
        archive_binding = None
        if args.ci_archive:
            check_pin(read_bound(args.ci_archive, ledger), profile["ci_archive_pin"],
                      "original CI archive")
            archive_binding = verify_archive(args.ci_archive, ci, profile, ledger)
            require(archive_binding["component_members"] == 51,
                    "fixed CI component archive member count")
        for path in (ci, local):
            reread_inventory_members(path)
        for path, before in ledger.items():
            require(identity(path) == before, "input/tool changed during analysis: " + path)
        report.update(
            status="PASS",
            statement=(
                "For every five-u64 input and arbitrary initial local stack/callee-saved state "
                "under the explicit ordinary-mode and memory preconditions, the modeled original "
                "public entry returns the frozen mlock predicate in full RAX, preserves caller-owned "
                "callee-saved state and the return address, and confines writes to its local stack. "
                "All five ordinary return partitions match; both fixed checked-shift UD2 edges "
                "are infeasible from propagated RCX=12 and unsigned 12<64."),
            method="Exact byte decoder plus symbolic register/stack propagation, independent Boolean partition/formula identity and fixed-guard CFG evidence; no concrete input sampling or SMT oracle.",
            component=profile["slug"], original_objects_identical=True,
            ci_receipt=ci_receipt, local_receipt=local_receipt, official_ci=official_ci,
            object_binding=binding, original_complete_text_hex=text.hex(),
            instruction_decoding=[public_instruction(row) for row in decoded.values()],
            disassembly_audit=audit, relation=relation,
            preconditions=PRECONDITIONS, limitations=LIMITATIONS,
            primary_architecture_references=INTEL_REFERENCES,
            python_runtime=dict(executable=identity(Path(sys.executable)), version=sys.version),
            checker=identity(CHECKER_PATH), analysis_core=identity(CORE_PATH),
            analysis_core_loading=dict(
                method="pinned immutable Python source bytes, directly compiled and executed",
                source_bytes=len(CORE_BYTES), source_sha256=sha(CORE_BYTES),
                source_git_blob=git_blob(CORE_BYTES),
                core_bytecode_cache_lookup=False, python_analysis_source_compilations=1,
                verified_buffer_matches_source_file=True, shared_core_modified=False),
            ci_archive_binding=archive_binding,
            all_inputs_and_tools_reread_unchanged=True,
            complete_input_tree_member_sets_reread_unchanged=True,
            saved_disassembly_outputs_reread_unchanged=True,
            input_tool_inventory=list(ledger.values()),
            physical_effects_qualified=False, full_runtime_stack_qualified=False,
            syscall_12_qualified=False, full_linux_acceptance=False,
            capability_authentication_performed=False,
            vm_locked_authentication_performed=False,
            process_mm_snapshot_owner_implemented=False,
            native_trap_behavior_observed=False)
    except Exception as error:
        report.update(error_type=type(error).__name__, error=str(error),
                      input_tool_inventory=list(ledger.values()),
                      preconditions=PRECONDITIONS, limitations=LIMITATIONS)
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
        print(json.dumps(dict(status="FAIL", schema=profile["schema"],
                              report=str(report_path), report_bytes_reread_identical=False,
                              error_type=type(error).__name__, error=str(error),
                              unverified_report_cleanup_error=cleanup_error,
                              subject_entries_executed=0), sort_keys=True))
        return 1
    relation = report.get("relation", {})
    print(json.dumps(dict(
        status=report["status"], schema=profile["schema"], report=str(report_path),
        report_sha256=sha(raw), report_bytes_reread_identical=True,
        reachable_instructions=relation.get("reachable_instructions"),
        proven_unreachable_instructions=relation.get("proven_unreachable_instructions"),
        total_accounted_instructions=relation.get("total_accounted_instructions"),
        total_accounted_text_bytes=relation.get("total_accounted_text_bytes"),
        static_return_paths=relation.get("static_return_paths"),
        subject_entries_executed=0, error=report.get("error")), sort_keys=True))
    return 0 if report["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
