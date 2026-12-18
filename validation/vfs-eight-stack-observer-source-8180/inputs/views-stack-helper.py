#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check conditional stack bounds for two exact original views objects.

Only read-only objdump and Python allocation analysis run here. No subject
entry, native library, compiler, linker, guest or modified image is used.
"""
from __future__ import annotations

import argparse
import ast
import builtins
from collections import Counter
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import struct
import subprocess
import symtable
import sys
import types

if sys.flags.optimize or not __debug__:
    raise SystemExit("Static stack analysis requires Python assertions")

ROOT = Path(__file__).resolve().parents[1]
ANALYZER_BLOB = "21dc285a6edaff200e0207a59ad6c95a097646c6"
ANALYZER_SHA256 = "bdd029a8dce12820d186d261c4095d6ae5fca880a2a56cc0f83f211485a20b37"
POLICY_BLOB = "69d99ca24efd3b8eae23675a713657bfe5342869"
VIEWS_LOCK_SHA256 = "2ad5f551648c35e6f4c9fe7ef926a6e578a8be93f0b04eea00db4052523cff67"
LINUX_LOCK_SHA256 = "6ad81e258afdd275df6b51739cea1ea47230879921179c44873d7940121bae27"
COMPILER_SHA256 = "58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4"
SELECTED_DEFINITIONS = (
    "ProofError", "require", "Instruction", "direct_target",
    "push_pop_register", "immediate", "_frame_access", "Analyzer",
)
SELECTED_CONSTANTS = (
    "ENTER_TAIL", "CONDITIONAL", "ORDINARY", "READ_ONLY",
    "SP_NAMES", "BP_NAMES", "R12_NAMES", "REG64",
)
ALLOWED_EXTERNAL_GLOBALS = frozenset((
    "ValueError", "any", "bytes", "dataclass", "dict", "frozenset",
    "int", "len", "property", "re", "set", "str",
))
PROFILES = json.loads(r'''{
  "disk-init-elf-accounting": {
    "compile_schema": "heptakernel.disk-init-elf-accounting-compile.v1",
    "abi_schema": "heptakernel.disk-init-elf-accounting-abi.v1",
    "export": "native_disk_init_elf_accounting",
    "source_path": "src/disk_init_elf_accounting.hepta",
    "abi_path": "compatibility/disk-init-elf-accounting-abi.json",
    "proof_path": "compatibility/disk-init-elf-accounting-static-proof.json",
    "source_bytes": 32146,
    "source_sha256": "4607ebb87f303e7e63d9bc6422879d75de478079266a6e5faaa4deba804bc543",
    "source_pins": {
      "tools/author_disk_init_elf_accounting.py": {
        "bytes": 36260,
        "sha256": "1032b84068bd8a5fe3e1d3b1d445e9da871d0e18d61f3a0db0c94c6ae0bcffa7",
        "git_blob": "641352ec1593f20349f90435b3da1cc93c151ad8"
      },
      "src/disk_init_elf_accounting.hepta": {
        "bytes": 32146,
        "sha256": "4607ebb87f303e7e63d9bc6422879d75de478079266a6e5faaa4deba804bc543",
        "git_blob": "23fe59204a9e81c0a0f4ba15a53c42299bfa0752"
      },
      "compatibility/disk-init-elf-accounting-abi.json": {
        "bytes": 10136,
        "sha256": "91693f06872285b0a6fa23bbe5aba4e1f64914ef94d120c62c0603ee9963cd07",
        "git_blob": "a99484286d24d7c8a8a65c470ea187e4677856f3"
      },
      "compatibility/disk-init-elf-accounting-static-proof.json": {
        "bytes": 13852,
        "sha256": "556d0f0a4a6632719c083c70f355b8be8ccb332bb25d3b48a048dd7747490abb",
        "git_blob": "f93f0bae24ad2ea49b29968879f5d1a5e0f2c566"
      },
      "docs/disk-init-elf-accounting.md": {
        "bytes": 7316,
        "sha256": "2609c78137202e64fcd2772519b83d2edf53102468b944cb1c487437d7be98bc",
        "git_blob": "4cb85e04f01a36ed05f18848f0e6db799b5e9bd5"
      }
    },
    "object_bytes": 25784,
    "object_sha256": "6fba4cb1ed5bdc1512d736d2be8d05ba961c91b5041e8922f4abb12a0e2ba689",
    "object_git_blob": "034a64b0a8402d793452bb16bd9af22b51ac8579",
    "text_bytes": 24676,
    "text_sha256": "2939e1222a6c3a65aabd0ed4d60c1a21c6ac7f001464beef7dce7bfefc099d20",
    "metadata_sha256": "3bc7c93bb57dd867bee7c24b16363b974002d0631525e5be8945b439449914b8",
    "parameters": [
      6,
      7
    ],
    "source_parameters": [
      "readbuf",
      "mutbuf"
    ],
    "machine_argument_words": 4,
    "entry": 24595,
    "function_starts": [
      0,
      1368,
      1914,
      3800,
      19345,
      19656,
      20007,
      20358,
      22779,
      23744,
      24595
    ],
    "source_function_names": [
      "native_disk_init_elf_accounting",
      "elf_accounting_header_profile",
      "elf_accounting_publish",
      "elf_accounting_admit",
      "read16",
      "read32",
      "read64",
      "layout_policy",
      "layout_read",
      "elf_accounting_store64"
    ],
    "local_source_call_sites": 56,
    "instructions": 3889,
    "trap_sites": 29,
    "required_receipts": 2,
    "ci_receipt_pin": {
      "bytes": 3295,
      "sha256": "9b6ef08147a325903663695ffe7a8ddaf8fe06a4c543675cabb30ff44be9e039",
      "git_blob": "ac55dad962fd116492de21be94535702055923d2",
      "schema": "heptakernel.disk-init-elf-accounting-compile-ci.v1",
      "source_commit": "6b9906981fa80ff82287fc8769d16dbf447d8fcb",
      "run_id": 49777488635
    }
  },
  "disk-init-data-rlimit-snapshot": {
    "compile_schema": "heptakernel.disk-init-data-rlimit-snapshot-compile.v1",
    "abi_schema": "heptakernel.disk-init-data-rlimit-snapshot-abi.v1",
    "export": "native_disk_init_data_rlimit_snapshot",
    "source_path": "src/disk_init_data_rlimit_snapshot.hepta",
    "abi_path": "compatibility/disk-init-data-rlimit-snapshot-abi.json",
    "proof_path": "compatibility/disk-init-data-rlimit-snapshot-static-proof.json",
    "source_bytes": 11830,
    "source_sha256": "58c4dcf6b7065334667b771da213e9be1ebccc1bac2ae7536209bfcac19feaf7",
    "source_pins": {
      "tools/author_disk_init_data_rlimit_snapshot.py": {
        "bytes": 51400,
        "sha256": "9d858ee432b326f7ad60603f7347ce4df98cf34b7b3ea85d7fb58f80cde5b8d5",
        "git_blob": "6156c63de69a1354cdff0b763d19fd4ac703b39d"
      },
      "src/disk_init_data_rlimit_snapshot.hepta": {
        "bytes": 11830,
        "sha256": "58c4dcf6b7065334667b771da213e9be1ebccc1bac2ae7536209bfcac19feaf7",
        "git_blob": "5f0de1dd78f4189aa21054321212dd1a2181a488"
      },
      "compatibility/disk-init-data-rlimit-snapshot-abi.json": {
        "bytes": 11904,
        "sha256": "71420ae434d27ca3e7520e59eacf85d8e44041b6a810bafd33f309110724fd48",
        "git_blob": "fd32fc684927f44c08c29aff6b9c3d4f0e9ca898"
      },
      "compatibility/disk-init-data-rlimit-snapshot-static-proof.json": {
        "bytes": 16172,
        "sha256": "a899748588218b1790b400fd5c6901b18c4bc16ea18250fd73a2effa140c7d99",
        "git_blob": "3db0727995039d775801a889ad3a5e00cb4f9071"
      },
      "docs/disk-init-data-rlimit-snapshot.md": {
        "bytes": 9467,
        "sha256": "007bb35a55adca36a4b4ce4f0eefb817d3751026c44a308527b4d710db015dc1",
        "git_blob": "29bccefbaeafe49590987e8595348834b27dfd1b"
      }
    },
    "object_bytes": 8208,
    "object_sha256": "b5a87d8edd7b5e3bdecbcf4f912d4d829b1cabbc95f3efa9bdda19a2d50f1f45",
    "object_git_blob": "533a701051c02dbc7c23d860e0ab748f5d0dc503",
    "text_bytes": 7089,
    "text_sha256": "2a53c9764f6124ca307d3781704a1910d47cbe5b9f12c8d1c3817456b587d43b",
    "metadata_sha256": "7775f1998711920aa2f3fdfdc2bbbe743706ebc08dc9bf38353ec54149205cd2",
    "parameters": [
      6,
      6,
      7
    ],
    "source_parameters": [
      "readbuf",
      "readbuf",
      "mutbuf"
    ],
    "machine_argument_words": 6,
    "entry": 6988,
    "function_starts": [
      0,
      3527,
      5253,
      6137,
      6988
    ],
    "source_function_names": [
      "native_disk_init_data_rlimit_snapshot",
      "data_rlimit_valid_brk_state",
      "data_rlimit_read_word",
      "data_rlimit_write_word"
    ],
    "local_source_call_sites": 32,
    "instructions": 1095,
    "trap_sites": 4,
    "required_receipts": 2,
    "ci_receipt_pin": {
      "bytes": 4957,
      "sha256": "e5e04096baf970d2ef8a61e70c66feabcc74cffeda82d61240dfbdc290205f95",
      "git_blob": "0d0f6ce7edb0d0a5de8e01c3909450fafea2203c",
      "schema": "heptakernel.disk-init-data-rlimit-snapshot-compile-ci.v1",
      "source_commit": "ebf9bf0a3431333cbfba2c152fd531e37b3d6a0e",
      "run_id": 49788236988
    }
  }
}''')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def git_blob(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()


def identity(path, raw):
    return dict(path=str(Path(path).resolve()), bytes=len(raw),
                sha256=sha(raw), git_blob=git_blob(raw))


def read_bound(path, ledger):
    path = Path(path).resolve()
    require(path.is_file(), "missing input " + str(path))
    raw = path.read_bytes()
    row = identity(path, raw)
    key = str(path)
    require(key not in ledger or ledger[key] == row, "input changed " + key)
    ledger[key] = row
    return raw


def saved_bytes(path, raw, ledger):
    path.write_bytes(raw)
    require(path.read_bytes() == raw, "saved output differs " + str(path))
    require(read_bound(path, ledger) == raw, "saved output custody " + str(path))
    return ledger[str(path.resolve())]


def verify_receipt(path, profile, ledger, label):
    path = path.resolve()
    root = path.parent
    report = json.loads(read_bound(path, ledger))
    require(report["schema"] == profile["compile_schema"]
            and report["status"] == "PASS", "compile receipt schema/status")
    require(report["subject_entries_executed"] == 0
            and report["native_libraries_loaded"] == 0
            and report["native_prelink_entries_executed"] == 0
            and report["guest_executions"] == 0
            and report["native_compilations"] == 2
            and report["identical_empty_PATH_compiles"] == 2,
            "compile-only receipt counters")
    inventory = report["artifact_inventory"]
    require(isinstance(inventory, dict) and inventory, "missing artifact inventory")
    for name, expected in sorted(inventory.items()):
        relative = PurePosixPath(name)
        require(not relative.is_absolute() and ".." not in relative.parts,
                "unsafe inventory path")
        item = root / relative
        require(not item.is_symlink() and item.resolve().is_relative_to(root),
                "inventory symlink or escape")
        raw = read_bound(item, ledger)
        require(len(raw) == expected["bytes"] and sha(raw) == expected["sha256"]
                and git_blob(raw) == expected["git_blob"], "inventory identity " + name)
    require(report["artifact_inventory_excludes"] == ["report.json"],
            "unexpected artifact exclusions")
    actual = {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()}
    require(actual == set(inventory) | {"report.json"}, "unlisted/missing artifacts")
    obj = read_bound(root / "original.o", ledger)
    require(len(obj) == profile["object_bytes"]
            and sha(obj) == profile["object_sha256"]
            and git_blob(obj) == profile["object_git_blob"], "original object identity")
    require(report["original_object"]["sha256"] == sha(obj)
            and report["text_binding"]["original_complete_text_sha256"]
                == profile["text_sha256"]
            and report["text_binding"]["original_complete_text_bytes"]
                == profile["text_bytes"], "object/text receipt binding")
    require(len(report["compile_runs"]) == 2, "compile run count")
    for n, run in enumerate(report["compile_runs"], 1):
        require(run["exit_code"] == 0 and run["environment"] == {"PATH": ""}
                and run["stdin_bytes"] == profile["source_bytes"]
                and run["stdin_sha256"] == profile["source_sha256"],
                "original compilation provenance")
        require(read_bound(root / ("compile-%d.stdout" % n), ledger) == obj
                and not read_bound(root / ("compile-%d.stderr" % n), ledger),
                "original compilation streams")
    source = root / "inputs/source"
    for name, pin in profile["source_pins"].items():
        raw = read_bound(source / name, ledger)
        require(len(raw) == pin["bytes"] and sha(raw) == pin["sha256"]
                and git_blob(raw) == pin["git_blob"], "frozen source " + name)
    abi = json.loads(read_bound(source / profile["abi_path"], ledger))
    proof = json.loads(read_bound(source / profile["proof_path"], ledger))
    require(abi["schema"] == profile["abi_schema"]
            and abi["export"] == profile["export"]
            and abi["source_sha256"] == profile["source_sha256"]
            and abi["parameters"] == profile["source_parameters"]
            and abi["result"] == "u32"
            and abi["effects"] == ["read", "write", "trap"]
            and abi["machine_argument_words"] == profile["machine_argument_words"],
            "frozen views source ABI")
    source_raw = read_bound(source / profile["source_path"], ledger)
    names = re.findall(r"^fn ([A-Za-z_][A-Za-z_0-9]*)\(", source_raw.decode(), re.M)
    graph = proof["source_graph"]
    require(names == graph["function_names"] == profile["source_function_names"]
            and graph["local_call_sites"] == profile["local_source_call_sites"]
            and graph["external_imports"] == 0, "frozen source graph")
    lock = read_bound(source / "compatibility/hia-link-views-toolchain-lock.json", ledger)
    require(sha(lock) == VIEWS_LOCK_SHA256
            and json.loads(lock)["compiler_sha256"] == COMPILER_SHA256,
            "views compiler lock")
    require(sha(read_bound(source / "compatibility/linux-source-lock.json", ledger))
            == LINUX_LOCK_SHA256, "Linux source lock")
    for name in ("compiler-seed", "compiler", "compiler-rebuilt-1", "compiler-rebuilt-2"):
        require(sha(read_bound(root / "inputs/views-compiler" / name, ledger))
                == COMPILER_SHA256, "original compiler generation")
    return obj, graph, dict(label=label, report=ledger[str(path)],
        artifact_inventory_files=len(inventory), original_compiler_invocations=2,
        new_compiler_invocations=0, provenance="retained compile-only receipt supplied for inspection")


def verify_ci_attestation(path, native_path, profile, ledger):
    raw = read_bound(path, ledger)
    pin = profile["ci_receipt_pin"]
    require(len(raw) == pin["bytes"] and sha(raw) == pin["sha256"]
            and git_blob(raw) == pin["git_blob"], "fixed retained CI attestation")
    ci = json.loads(raw)
    require(ci["schema"] == pin["schema"] and ci["status"] == "PASS"
            and ci["source_commit"] == pin["source_commit"]
            and ci["strict_clean_git_tree"] is True
            and ci["complete_inventory_reread"] is True,
            "CI schema/source/clean-tree custody")
    native_raw = read_bound(native_path, ledger)
    native = json.loads(native_raw)
    for field in ("bytes", "sha256", "git_blob"):
        require(ci["build_report"][field] == identity(native_path, native_raw)[field],
                "CI attestation names a different build report")
    require(ci["source_inputs"] == len(native["source_inputs"])
            and ci["compiler_inputs"] == len(native["compiler_inputs"])
            and ci["saved_artifacts"] == len(native["artifact_inventory"])
            and ci["metadata"] == native["metadata"]
            and ci["text_binding"] == native["text_binding"], "CI/native inventory binding")
    for name in ("original_object", "analysis_elf"):
        item = native_path.parent / ("original.o" if name == "original_object" else "analysis.elf")
        observed = identity(item, read_bound(item, ledger))
        for field in ("bytes", "sha256", "git_blob"):
            require(ci[name][field] == observed[field], "CI object/analysis identity")
    require(ci["native_compilations"] == 2
            and all(ci[k] == 0 for k in ("subject_entries_executed",
                "native_libraries_loaded", "native_prelink_entries_executed",
                "guest_executions", "privileged_executions"))
            and ci["runtime_activation"] is False, "CI compile-only scope")
    return dict(attestation=ledger[str(path.resolve())], schema=ci["schema"],
        source_commit=ci["source_commit"], retained_run_id=pin["run_id"],
        exact_retained_attestation_pin=True, native_build_report_bound=True,
        complete_object_metadata_inventory_bound=True,
        strict_clean_git_tree=True, independently_contacts_CI_service=False)


def parse_object(raw, profile):
    require(raw[:16] == b"\x7fELF\x02\x01\x01" + b"\0" * 9, "ELF identity")
    h = struct.unpack_from("<HHIQQQIHHHHHH", raw, 16)
    require(h[:5] == (1, 62, 1, 0, 0)
            and h[6:12] == (0, 64, 0, 0, 64, 8)
            and h[12] == 4 and h[5] + 8 * 64 == len(raw), "canonical ELF64 ET_REL")
    rows = [struct.unpack_from("<IIQQQQIIQQ", raw, h[5] + i * 64) for i in range(8)]
    require(rows[0] == (0,) * 10, "null section")
    strings = raw[rows[4][4]:rows[4][4] + rows[4][5]]
    names, sections = [], {}
    for i, row in enumerate(rows):
        require(row[0] < len(strings), "section name offset")
        end = strings.find(b"\0", row[0])
        require(end >= 0 and row[4] + row[5] <= h[5], "section boundary")
        name = strings[row[0]:end].decode("ascii")
        names.append(name)
        sections[name] = raw[row[4]:row[4] + row[5]]
    require(names == ["", ".text", ".symtab", ".strtab", ".shstrtab",
                     ".note.GNU-stack", ".rela.text", ".hia.abi"], "section set")
    text = sections[".text"]
    require(rows[1][1:4] == (1, 6, 0) and rows[1][8:] == (16, 0)
            and len(text) == profile["text_bytes"]
            and sha(text) == profile["text_sha256"], "complete original text")
    require(not sections[".rela.text"] and not sections[".note.GNU-stack"],
            "external relocations or stack payload")
    symbols = sections[".symtab"]
    require(rows[2][1] == 2 and rows[2][6:] == (3, 2, 8, 24)
            and len(symbols) == 72 and symbols[:24] == b"\0" * 24, "symbol table")
    require(struct.unpack_from("<IBBHQQ", symbols, 24) == (0, 3, 0, 1, 0, 0),
            "private section symbol")
    export = profile["export"].encode()
    require(sections[".strtab"] == b"\0" + export + b"\0"
            and struct.unpack_from("<IBBHQQ", symbols, 48)
                == (1, 18, 0, 1, profile["entry"], len(text) - profile["entry"]),
            "fixed public wrapper")
    meta = sections[".hia.abi"]
    require(len(meta) == 352 and sha(meta) == profile["metadata_sha256"]
            and meta[:32] == b"HIALVW01" + struct.pack("<QQQ", 1, 1, 320),
            "complete HIALVW01 metadata")
    record = meta[32:]
    params = tuple(profile["parameters"])
    require(struct.unpack_from("<5Q", record) == (2, len(export), len(params), 3, 14)
            and struct.unpack_from("<16Q", record, 40) == params + (0,) * (16 - len(params))
            and record[168:296] == export + b"\0" * (128 - len(export))
            and struct.unpack_from("<3Q", record, 296) == (2, 0, 1),
            "exact view metadata binding")
    return text, dict(object_bytes=len(raw), object_sha256=sha(raw),
        object_git_blob=git_blob(raw), text_bytes=len(text), text_sha256=sha(text),
        metadata_bytes=len(meta), metadata_sha256=sha(meta),
        entry_offset=profile["entry"], export_bytes=len(text)-profile["entry"],
        external_relocations=0, imports=0)


def load_analyzer(path, ledger):
    raw = read_bound(path, ledger)
    require(sha(raw) == ANALYZER_SHA256 and git_blob(raw) == ANALYZER_BLOB,
            "original Analyzer source identity")
    original = ast.parse(raw, filename=str(path))
    wanted = set(SELECTED_DEFINITIONS) | set(SELECTED_CONSTANTS)
    selected, names, records, future_count = [], [], [], 0
    for node in original.body:
        name = None
        if isinstance(node, (ast.ClassDef, ast.FunctionDef)):
            name = node.name
        elif (isinstance(node, ast.Assign) and len(node.targets) == 1
              and isinstance(node.targets[0], ast.Name)):
            name = node.targets[0].id
        if isinstance(node, ast.ImportFrom) and node.module == "__future__":
            require(ast.dump(node, include_attributes=False) == ast.dump(
                ast.parse("from __future__ import annotations").body[0],
                include_attributes=False), "changed future directive")
            name = "__future__.annotations"
            future_count += 1
        elif name not in wanted:
            continue
        require(name not in names, "duplicate selected definition")
        names.append(name)
        selected.append(node)
        dumped = ast.dump(node, include_attributes=False).encode()
        records.append(dict(name=name, source_line=node.lineno,
            source_end_line=node.end_lineno, unchanged_AST_sha256=sha(dumped)))
    require(future_count == 1 and set(names) == wanted | {"__future__.annotations"},
            "incomplete exact Analyzer subset")
    module = ast.Module(body=selected, type_ignores=[])
    frozen_dump = ast.dump(module, include_attributes=False)
    symbols = symtable.symtable(ast.unparse(module), str(path), "exec")
    globals_used = set()
    def visit(table):
        for symbol in table.get_symbols():
            if symbol.is_referenced() and symbol.is_global():
                globals_used.add(symbol.get_name())
        for child in table.get_children():
            visit(child)
    visit(symbols)
    external = globals_used - wanted
    require(external <= ALLOWED_EXTERNAL_GLOBALS, "unbound Analyzer global")
    for name in external - {"re", "dataclass"}:
        require(hasattr(builtins, name), "unknown builtin dependency")
    module_name = "_heptakernel_verified_original_stack_subset"
    require(module_name not in sys.modules, "analysis module namespace in use")
    analysis_module = types.ModuleType(module_name)
    namespace = analysis_module.__dict__
    namespace.update(__file__=str(path), re=re, dataclass=dataclass,
                     __builtins__=builtins.__dict__)
    # The selected nodes are the unmodified objects parsed from the same
    # complete verified immutable bytes. No text import or pyc path is used.
    sys.modules[module_name] = analysis_module
    try:
        exec(compile(module, str(path), "exec", flags=0,
                     dont_inherit=True, optimize=0), namespace)
    finally:
        del sys.modules[module_name]
    require(ast.dump(module, include_attributes=False) == frozen_dump,
            "Analyzer AST modified while loading")
    require(read_bound(path, ledger) == raw, "executed Analyzer source changed")
    return namespace, dict(original_source=ledger[str(path.resolve())],
        original_git_blob=ANALYZER_BLOB, selected_nodes=records,
        selected_definitions=list(SELECTED_DEFINITIONS),
        selected_constants=list(SELECTED_CONSTANTS),
        selected_future_directives=["annotations"],
        complete_selected_AST_sha256=sha(frozen_dump.encode()),
        referenced_globals=sorted(globals_used),
        external_globals=sorted(external), closure_complete=True,
        same_verified_source_bytes_parsed=True, selected_AST_unmodified=True,
        full_original_module_imported=False, runtime_builder_imported=False,
        analysis_source_bytecode_cache_lookup=False,
        python_analysis_AST_compilations=1)


def decode_original(path, text, profile, model, objdump, output, ledger):
    objdump = objdump.resolve()
    read_bound(objdump, ledger)
    commands = []
    stdout = None
    for label, argv in (
        ("objdump-version", [str(objdump), "--version"]),
        ("objdump-text", [str(objdump), "-d", "-z", "-w", "-M", "intel",
                          "--insn-width=16", str(path.resolve())]),
    ):
        run = subprocess.run(argv, capture_output=True, check=False, timeout=30)
        streams = {}
        for kind, value in (("stdout", run.stdout), ("stderr", run.stderr)):
            streams[kind] = saved_bytes(output / (label + "." + kind), value, ledger)
        require(run.returncode == 0 and not run.stderr, "objdump failed/diagnostic")
        commands.append(dict(argv=argv, exit_code=run.returncode, **streams))
        if label == "objdump-text":
            stdout = run.stdout.decode("utf-8")
    require(stdout is not None, "missing disassembly")
    cursor, decoded, records = 0, {}, []
    for line in stdout.splitlines():
        match = re.match(r"^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}[ \t]+)+)(.*)$", line)
        if not match:
            continue
        address, raw = int(match[1], 16), bytes.fromhex(match[2])
        rendered = match[3].split("#", 1)[0].strip()
        parts = rendered.split(None, 1)
        require(address == cursor and 0 < len(raw) <= 15
                and text[address:address + len(raw)] == raw and parts,
                "disassembly gap/overlap/byte mismatch")
        operation, operands = parts[0], parts[1] if len(parts) == 2 else ""
        decoded[address] = model["Instruction"](address, raw, operation, operands)
        records.append(dict(address=address, raw_hex=raw.hex(),
                            operation=operation, operands=operands))
        cursor += len(raw)
    require(cursor == len(text) and len(decoded) == profile["instructions"],
            "incomplete original text decoding")
    raw = (json.dumps(records, indent=2, sort_keys=True) + "\n").encode()
    decoded_identity = saved_bytes(output / "decoded-instructions.json", raw, ledger)
    return decoded, dict(commands=commands, decoded_instruction_count=len(decoded),
        complete_text_bytes=cursor, decoded_instructions=decoded_identity,
        complete_original_text_covered=True,
        ordinary_mnemonics_and_operands_trust_recorded_objdump=True,
        direct_control_targets_checked_from_original_bytes=True,
        independent_machine_value_semantics_validation=False)


def local_frame(start, end, decoded, model):
    first = decoded[start]
    second = decoded.get(first.following)
    require(first.raw == b"\x55" and first.operation == "push"
            and first.operands == "rbp" and second is not None
            and second.raw == b"\x48\x89\xe5"
            and second.operation == "mov" and second.operands == "rbp,rsp",
            "fixed frame entry")
    cursor, debt, chunks, probes = second.following, 8, [], []
    while cursor < end:
        instruction = decoded[cursor]
        if instruction.operation != "sub" or not instruction.operands.startswith("rsp,"):
            break
        require(instruction.raw[:3] == b"\x48\x81\xec"
                and len(instruction.raw) == 7, "unbound frame allocation encoding")
        allocation = model["immediate"](instruction.operands)
        require(allocation == int.from_bytes(instruction.raw[3:], "little")
                and 0 < allocation <= 4096, "frame allocation immediate")
        debt += allocation
        chunks.append(dict(address=cursor, bytes=allocation, debt_after=debt,
                           raw_hex=instruction.raw.hex()))
        cursor = instruction.following
        instruction = decoded.get(cursor)
        if instruction is not None and instruction.raw == b"\x48\x8b\x04\x24":
            require(instruction.operation == "mov"
                    and instruction.operands == "rax,QWORD PTR [rsp]", "probe decoding")
            probes.append(dict(address=cursor, bytes=8, debt=debt))
            cursor = instruction.following
    require(chunks, "missing fixed allocation")
    mutation_sites = []
    for address in sorted(a for a in decoded if start <= a < end):
        instruction = decoded[address]
        dest = instruction.operands.split(",", 1)[0]
        if (instruction.operation not in model["READ_ONLY"]
                and dest in model["SP_NAMES"]):
            mutation_sites.append(address)
    require(mutation_sites == [c["address"] for c in chunks],
            "stack mutation outside the fixed allocation prologue")
    return dict(saved_rbp_bytes=8, allocation_chunks=chunks,
                own_frame_bytes=debt, stack_probe_reads=probes)


def analyze(decoded, text, profile, source_graph, model, policy):
    starts = profile["function_starts"]
    require(starts == sorted(set(starts)) and starts[0] == 0
            and starts[-1] == profile["entry"], "fixed function starts")
    spans = list(zip(starts, starts[1:] + [len(text)]))
    names = dict(zip(starts[:-1], profile["source_function_names"]))
    names[profile["entry"]] = profile["export"] + "[SysV wrapper]"
    require(len(names) == len(starts), "fixed source-name annotation")
    def owner(address):
        matches = [lo for lo, hi in spans if lo <= address < hi]
        require(len(matches) == 1, "instruction outside fixed function")
        return matches[0]
    observed_calls, branches = [], []
    for address, instruction in sorted(decoded.items()):
        require(instruction.following <= dict(spans)[owner(address)],
                "instruction crosses fixed function boundary")
        if instruction.operation in ("call", "jmp", *model["CONDITIONAL"]):
            target = model["direct_target"](instruction)
            require(target in decoded, "control target not a decoded boundary")
            if instruction.operation == "call":
                require(target in starts[:-1], "unknown/internal-wrapper call target")
                observed_calls.append(dict(address=address, target=target,
                    caller=owner(address), caller_name=names[owner(address)],
                    target_name=names[target], raw_hex=instruction.raw.hex()))
            else:
                require(owner(target) == owner(address), "cross-function branch")
                branches.append(dict(address=address, target=target,
                    operation=instruction.operation, function=owner(address),
                    raw_hex=instruction.raw.hex()))
    require(sorted({c["target"] for c in observed_calls}) == starts[:-1]
            and len(observed_calls) == profile["local_source_call_sites"] + 1,
            "complete fixed call target/site set")
    actual_pairs = Counter((c["caller_name"], c["target_name"])
        for c in observed_calls if c["caller"] != profile["entry"])
    source_pairs = Counter((c["caller"], c["callee"]) for c in source_graph["calls"])
    require(actual_pairs == source_pairs, "source/object call multiplicities")
    wrapper_calls = [c for c in observed_calls if c["caller"] == profile["entry"]]
    require(len(wrapper_calls) == 1 and wrapper_calls[0]["target"] == 0,
            "public wrapper private call")
    analyzer = model["Analyzer"](decoded, spans, {}, None, 262144)
    root = analyzer.function(profile["entry"])
    require(analyzer.decoded_reachable == set(decoded), "uncovered original instruction")
    require({k for k in analyzer.functions} == {(s, "native") for s in starts},
            "incomplete fixed function graph")
    require(not analyzer.handoff_sites and len(analyzer.trap_sites) == profile["trap_sites"],
            "unexpected handoff/trap set")
    all_calls = {c["address"]: c for f in analyzer.functions.values() for c in f["calls"]}
    require(set(all_calls) == {c["address"] for c in observed_calls},
            "Analyzer omitted/added call site")
    functions, bound_calls = [], []
    for lo, hi in spans:
        frame = local_frame(lo, hi, decoded, model)
        row = analyzer.functions[(lo, "native")]
        require(row["instructions"] == sum(lo <= a < hi for a in decoded),
                "incomplete function CFG")
        expected = frame["own_frame_bytes"]
        for call in row["calls"]:
            child = analyzer.functions[(call["target"], "native")]
            require(call["caller_debt"] == frame["own_frame_bytes"]
                    and call["bound"] == call["caller_debt"] + 8 + child["bytes"],
                    "call composition mismatch")
            expected = max(expected, call["bound"])
            bound_calls.append(dict(**call, caller=lo, caller_name=names[lo],
                target_name=names[call["target"]], return_address_bytes=8,
                child_bound_bytes=child["bytes"],
                equation="caller_debt + 8 + child_bound_bytes"))
        require(row["bytes"] == expected, "function peak composition")
        functions.append(dict(**row, name=names[lo], text_start=lo, text_end=hi,
            text_bytes=hi-lo, text_sha256=sha(text[lo:hi]), **frame))
    traps = [dict(address=a, function=owner(a), function_name=names[owner(a)],
        raw_hex=decoded[a].raw.hex(), executed=False,
        boundary="UD2: analysis stops before any exception-entry stack")
        for a in sorted(analyzer.trap_sites)]
    require(all(t["raw_hex"] == "0f0b" for t in traps), "trap identity")
    inclusive = root["bytes"] + 8
    required = inclusive * policy["minimum_capacity_multiple"] + policy["additional_reserve_bytes"]
    return dict(component_bound_bytes=root["bytes"],
        incoming_call_return_address_bytes=8, incoming_call_inclusive_bytes=inclusive,
        required_standalone_capacity_bytes=required,
        minimum_capacity_multiple=policy["minimum_capacity_multiple"],
        additional_reserve_bytes=policy["additional_reserve_bytes"],
        capacities=[dict(name=name, capacity_bytes=capacity,
            standalone_policy_margin_bytes=capacity-required,
            component_only_policy_fits=required <= capacity,
            full_runtime_qualified=False)
            for name, capacity in (("boot", 65536), ("syscall", 262144))],
        actual_external_caller_debt_included=False,
        longest_chain=[dict(address=a, name=names[a]) for a in root["chain"]],
        functions=functions, calls=sorted(bound_calls, key=lambda c:c["address"]),
        direct_branches=branches, trap_boundaries=traps,
        function_name_annotation="frozen source order plus exact call-pair multiplicities",
        function_boundaries_inferred_from_prologues=False,
        reachable_functions=len(functions), reachable_instructions=len(decoded),
        decoded_text_bytes=len(text), all_original_text_reachable=True,
        all_direct_call_sites_analyzed=True, source_call_pairs_match=True,
        recursive_calls=0, indirect_calls=0, cross_function_branches=0,
        unknown_stack_effects=0, inconsistent_stack_merges=0,
        memory_value_semantics_proved=False, fault_entry_stack_included=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--component", required=True, choices=sorted(PROFILES))
    parser.add_argument("--ci-report", required=True, type=Path)
    parser.add_argument("--ci-attestation", required=True, type=Path)
    parser.add_argument("--local-report", required=True, type=Path)
    parser.add_argument("--analyzer", type=Path,
        default=ROOT / "tools/check_disk_init_boot_stack.py")
    parser.add_argument("--policy", type=Path,
        default=ROOT / "compatibility/disk-init-boot-stack-abi.json")
    parser.add_argument("--objdump", type=Path, default=Path("/usr/bin/objdump"))
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    output = args.output.resolve()
    created = False
    try:
        require(sys.flags.isolated == 1, "run Python analysis with -I")
        profile = PROFILES[args.component]
        ledger = {}
        checker = Path(__file__).resolve()
        read_bound(checker, ledger)
        read_bound(Path(sys.executable).resolve(), ledger)
        ci_path, local_path = args.ci_report.resolve(), args.local_report.resolve()
        roots = [ci_path.parent, local_path.parent]
        require(roots[0] != roots[1] and not roots[0].is_relative_to(roots[1])
                and not roots[1].is_relative_to(roots[0]), "distinct independent receipt trees required")
        require(all(not output.is_relative_to(r) and not r.is_relative_to(output)
                    for r in roots), "output overlaps retained input tree")
        require(not checker.is_relative_to(output)
                and not args.analyzer.resolve().is_relative_to(output)
                and not args.policy.resolve().is_relative_to(output)
                and not args.ci_attestation.resolve().is_relative_to(output),
                "output overlaps analysis source")
        require(not output.exists(), "fresh output directory required")
        obj, source_graph, ci_receipt = verify_receipt(ci_path, profile, ledger, "CI")
        other, other_graph, local_receipt = verify_receipt(local_path, profile, ledger, "local")
        require(obj == other and source_graph == other_graph
                and profile["required_receipts"] == 2,
                "independent original objects/source graphs differ")
        require(ci_receipt["report"]["sha256"] != local_receipt["report"]["sha256"],
                "the same compile receipt was supplied twice")
        ci_provenance = verify_ci_attestation(args.ci_attestation.resolve(),
            ci_path, profile, ledger)
        text, object_binding = parse_object(obj, profile)
        model, model_loading = load_analyzer(args.analyzer.resolve(), ledger)
        policy_raw = read_bound(args.policy.resolve(), ledger)
        require(git_blob(policy_raw) == POLICY_BLOB, "original stack policy identity")
        policy = json.loads(policy_raw)
        require(policy["schema"] == "heptakernel.disk-init-boot-stack-abi.v1"
                and policy["minimum_capacity_multiple"] == 3
                and policy["additional_reserve_bytes"] == 4096
                and policy["separate_stack_bytes"]
                    == {"fault":16384, "syscall":262144, "irq":262144}
                and policy["synchronous_only"] is True
                and policy["full_linux_acceptance"] == "HOLD", "original stack policy")
        output.mkdir(parents=True)
        created = True
        decoded, inspection = decode_original(ci_path.parent / "original.o", text,
            profile, model, args.objdump, output, ledger)
        stack = analyze(decoded, text, profile, source_graph, model, policy)
        require(all(c["component_only_policy_fits"] for c in stack["capacities"]),
                "component exceeds unchanged standalone policy")
        for path, expected in sorted(ledger.items()):
            require(identity(path, Path(path).read_bytes()) == expected,
                    "final input/tool/output identity " + path)
        report = dict(
            schema="heptakernel.disk-init-views-component-stack.v1",
            status="PASS", component=args.component,
            scope="conditional exact-original-object component stack allocation only",
            method="complete original text disassembly and unchanged pinned Analyzer AST subset",
            checker=ledger[str(checker)], analyzer_loading=model_loading,
            policy=ledger[str(args.policy.resolve())],
            python_runtime=dict(version=sys.version, isolated=True,
                executable=ledger[str(Path(sys.executable).resolve())]),
            ci_receipt=ci_receipt, local_receipt=local_receipt,
            ci_provenance=ci_provenance, distinct_compile_receipt_bytes=True,
            independently_retained_compile_receipts=2,
            original_objects_identical=True, object_binding=object_binding,
            original_complete_text_hex=text.hex(), disassembly=inspection, stack=stack,
            input_tool_output_inventory=list(ledger.values()),
            all_inputs_tools_and_saved_outputs_reread_unchanged=True,
            preconditions=[
                "Exact immutable x86-64 long-mode text, ordinary flat addressing and supported SysV entry; public-entry RSP is 8 modulo 16.",
                "Enough canonical nonwrapping, exclusively owned readable/writable stack exists for the reported component depth and incoming return word.",
                "The original HIA view/loan contracts hold: stable readable roots, valid writable spans, required mutable disjointness and no root alias with live stack/control words.",
                "Indirect pointer accesses remain governed by those view/loan contracts; this allocation analysis does not derive their values or prove arbitrary memory safety.",
                "The bound ends at ordinary RET or a recorded UD2; no exception, interrupt, signal, asynchronous/concurrent mutation or architectural entry/return frame is added.",
                "The caller supplies a valid return address and retains responsibility for its own live stack debt and the complete enclosing runtime call chain."
            ],
            limitations=[
                "This is a conservative allocation/RSP bound, not a source-to-machine value relation, loop termination proof, formal compiler proof or full CPU semantics proof.",
                "Objdump's ordinary mnemonic/operand rendering, the original narrow Analyzer, Python and its standard library remain trusted.",
                "Function names are frozen source-order annotations checked against all source/object call-pair multiplicities; stack calculations use exact numeric targets and boundaries.",
                "The two distinct compile receipts and exact pinned CI compile-ci receipt are rehashed and cross-bound to source commit/build/object/inventories; this task does not repeat compilation or independently contact/attest the CI service.",
                "Every UD2 remains an explicit unexecuted trap boundary. Exception-entry stack, recovery, nested faults and asynchronous paths are not qualified.",
                "The 3x plus 4096 comparisons use component plus incoming CALL only; actual outer caller debt and full boot/syscall runtime stack remain separate obligations."
            ],
            subject_entries_executed=0, native_libraries_loaded=0,
            native_prelink_entries_executed=0, compiler_invocations=0,
            linker_invocations=0, guest_executions=0,
            subject_object_mutations=0, read_only_objdump_invocations=2,
            python_analysis_AST_compilations=1,
            source_to_machine_value_semantics_qualified=False,
            arbitrary_memory_safety_qualified=False,
            formally_verified_checker_or_full_x86_model=False,
            actual_external_caller_debt_included=False,
            full_runtime_stack_qualified=False, physical_effects_qualified=False,
            runtime_activation=False, full_linux_acceptance=False)
        raw = (json.dumps(report, indent=2, sort_keys=True) + "\n").encode()
        path = output / "report.json"
        path.write_bytes(raw)
        require(path.read_bytes() == raw, "final report self-readback")
        print(json.dumps(dict(status="PASS", component=args.component,
            component_bound_bytes=stack["component_bound_bytes"],
            incoming_call_inclusive_bytes=stack["incoming_call_inclusive_bytes"],
            required_standalone_capacity_bytes=stack["required_standalone_capacity_bytes"],
            reachable_functions=stack["reachable_functions"],
            reachable_instructions=stack["reachable_instructions"],
            direct_call_sites=len(stack["calls"]),
            trap_boundaries=len(stack["trap_boundaries"]),
            files_reread=len(ledger), subject_entries_executed=0,
            report=identity(path, raw)), sort_keys=True))
        return 0
    except Exception as error:
        cleanup_error = None
        if created:
            try:
                (output / "report.json").unlink(missing_ok=True)
            except OSError as failure:
                cleanup_error = str(failure)
        print(json.dumps(dict(status="FAIL", error=type(error).__name__ + ": " + str(error),
                              report_cleanup_error=cleanup_error), sort_keys=True))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
