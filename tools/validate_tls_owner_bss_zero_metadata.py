#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Validate 61 synthetic BSS metadata cases with an isolated exact helper.

No repository module is imported, no ELF is parsed or loaded, no subprocess or
external compiler runs, and no native/guest code is entered. Two pinned Python
sources are parsed as text. Only three exact pure AST definitions are
materialized by Python's builtin AST compiler. Every predicate argument is a
fresh JSON dictionary/list or scalar. PASS qualifies these metadata cases only.
"""
from __future__ import annotations

import argparse
import ast
import builtins
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import traceback

if sys.flags.optimize or not __debug__:
    raise SystemExit("Metadata validation requires unoptimized Python")

SCHEMA = "heptakernel.tls-owner-bss-zero-metadata-validation.v1"
SOURCE_COMMIT = "0d1042ee0df6d878d91735b8bb2dafa11617912f"
CASE_SCHEMA = "heptakernel.tls-owner-bss-zero-metadata-cases.v1"
INPUT_PINS = json.loads(r'''[{"name":"helper_source","path":"tools/check_disk_init_tls_owner_syscall_stack.py","bytes":52904,"sha256":"05054da80bf0e1e13cabafb6d2a3e288324ebfed185a44b7fad85f5b18da0cdb","git_blob_sha1":"3a1abcc7a09a3dcc72daad829c941d89bc5d39af"},{"name":"pure_dependency_source","path":"tools/check_hia_kernel_tls_stack.py","bytes":33277,"sha256":"5ca7c09a8a166efbf10928fa3de535ea7379de6705738e9b48a2070ecedcd895","git_blob_sha1":"94bdb929b2ae5ac9bf6b3451a5174986f29a76da"},{"name":"metadata_cases","path":"validation/tls-owner-bss-zero-source-repair/metadata-cases.json","bytes":30347,"sha256":"48a5281cf6e0a7b196ccdf2874b915981f8d18b4317cc0181b41a6f2f4ef9e28","git_blob_sha1":"177bf5fa62174bf740bd123d46e492c05d079aed"}]''')
EXPECTED_CONTRACT = json.loads(r'''[{"index":0,"name":"elf64-descriptor","expected_result":"True","reason":"Complete positive target and complete .bss lie in the unique file-to-memory suffix.","expected_exception_message":null},{"index":1,"name":"elf64-irq-state","expected_result":"True","reason":"Complete positive target and complete .bss lie in the unique file-to-memory suffix.","expected_exception_message":null},{"index":2,"name":"elf64-whole-section","expected_result":"True","reason":"Complete positive target and complete .bss lie in the unique file-to-memory suffix.","expected_exception_message":null},{"index":3,"name":"elf64-first-byte","expected_result":"True","reason":"Complete positive target and complete .bss lie in the unique file-to-memory suffix.","expected_exception_message":null},{"index":4,"name":"elf64-last-byte","expected_result":"True","reason":"Complete positive target and complete .bss lie in the unique file-to-memory suffix.","expected_exception_message":null},{"index":5,"name":"elf64-descriptor-ending-at-tail","expected_result":"True","reason":"Complete positive target and complete .bss lie in the unique file-to-memory suffix.","expected_exception_message":null},{"index":6,"name":"elf32-descriptor","expected_result":"True","reason":"Complete positive target and complete .bss lie in the unique file-to-memory suffix.","expected_exception_message":null},{"index":7,"name":"elf32-irq-state","expected_result":"True","reason":"Complete positive target and complete .bss lie in the unique file-to-memory suffix.","expected_exception_message":null},{"index":8,"name":"elf32-whole-section","expected_result":"True","reason":"Complete positive target and complete .bss lie in the unique file-to-memory suffix.","expected_exception_message":null},{"index":9,"name":"elf32-first-byte","expected_result":"True","reason":"Complete positive target and complete .bss lie in the unique file-to-memory suffix.","expected_exception_message":null},{"index":10,"name":"elf32-last-byte","expected_result":"True","reason":"Complete positive target and complete .bss lie in the unique file-to-memory suffix.","expected_exception_message":null},{"index":11,"name":"elf32-descriptor-ending-at-tail","expected_result":"True","reason":"Complete positive target and complete .bss lie in the unique file-to-memory suffix.","expected_exception_message":null},{"index":12,"name":"zero-file-size-segment","expected_result":"True","reason":"No file-backed bytes are required; full BSS still has one nonempty RW memory owner.","expected_exception_message":null},{"index":13,"name":"nonallocated-section-overlap","expected_result":"True","reason":"A nonallocated section does not contribute an overlapping loaded file-backed range.","expected_exception_message":null},{"index":14,"name":"empty-allocated-file-section","expected_result":"True","reason":"An empty section has no overlapping bytes.","expected_exception_message":null},{"index":15,"name":"unsupported-elf-width","expected_result":"REFUSE","reason":"Only 32 and 64.","expected_exception_message":"BSS zero proof requires an original ELF32/ELF64 ET_EXEC image"},{"index":16,"name":"noninteger-elf-width","expected_result":"REFUSE","reason":"Exact integer width.","expected_exception_message":"BSS zero proof requires an original ELF32/ELF64 ET_EXEC image"},{"index":17,"name":"non-executable-kind","expected_result":"REFUSE","reason":"ET_EXEC only.","expected_exception_message":"BSS zero proof requires an original ELF32/ELF64 ET_EXEC image"},{"index":18,"name":"boolean-elf-kind","expected_result":"REFUSE","reason":"Bool is not exact int.","expected_exception_message":"BSS zero proof requires an original ELF32/ELF64 ET_EXEC image"},{"index":19,"name":"negative-target","expected_result":"REFUSE","reason":"Unsigned target.","expected_exception_message":"BSS zero target is empty, negative or outside the ELF address width"},{"index":20,"name":"zero-target-size","expected_result":"REFUSE","reason":"Positive target required.","expected_exception_message":"BSS zero target is empty, negative or outside the ELF address width"},{"index":21,"name":"negative-target-size","expected_result":"REFUSE","reason":"Positive target required.","expected_exception_message":"BSS zero target is empty, negative or outside the ELF address width"},{"index":22,"name":"boolean-target","expected_result":"REFUSE","reason":"Exact integer target.","expected_exception_message":"BSS zero target is empty, negative or outside the ELF address width"},{"index":23,"name":"boolean-size","expected_result":"REFUSE","reason":"Exact integer extent.","expected_exception_message":"BSS zero target is empty, negative or outside the ELF address width"},{"index":24,"name":"fractional-target","expected_result":"REFUSE","reason":"Exact integer target.","expected_exception_message":"BSS zero target is empty, negative or outside the ELF address width"},{"index":25,"name":"fractional-size","expected_result":"REFUSE","reason":"Exact integer extent.","expected_exception_message":"BSS zero target is empty, negative or outside the ELF address width"},{"index":26,"name":"string-target","expected_result":"REFUSE","reason":"Exact integer target.","expected_exception_message":"BSS zero target is empty, negative or outside the ELF address width"},{"index":27,"name":"string-size","expected_result":"REFUSE","reason":"Exact integer extent.","expected_exception_message":"BSS zero target is empty, negative or outside the ELF address width"},{"index":28,"name":"elf64-target-wrap","expected_result":"REFUSE","reason":"End exceeds 2^64.","expected_exception_message":"BSS zero target is empty, negative or outside the ELF address width"},{"index":29,"name":"elf32-target-wrap","expected_result":"REFUSE","reason":"End exceeds 2^32.","expected_exception_message":"BSS zero target is empty, negative or outside the ELF address width"},{"index":30,"name":"target-start-before-section","expected_result":"REFUSE","reason":"Complete target must be inside .bss.","expected_exception_message":"complete BSS zero target is outside its bounded nonempty section"},{"index":31,"name":"target-end-after-section","expected_result":"REFUSE","reason":"Complete target must be inside .bss.","expected_exception_message":"complete BSS zero target is outside its bounded nonempty section"},{"index":32,"name":"missing-bss","expected_result":"REFUSE","reason":"Fixed named section required.","expected_exception_message":"BSS zero proof lacks the complete parsed section/load inventory"},{"index":33,"name":"bss-file-backed-type","expected_result":"REFUSE","reason":"Exact SHT_NOBITS required.","expected_exception_message":"BSS zero source is not exactly allocated writable SHT_NOBITS"},{"index":34,"name":"bss-not-writable","expected_result":"REFUSE","reason":"Exact flags3 required.","expected_exception_message":"BSS zero source is not exactly allocated writable SHT_NOBITS"},{"index":35,"name":"bss-executable","expected_result":"REFUSE","reason":"Exact flags3 required.","expected_exception_message":"BSS zero source is not exactly allocated writable SHT_NOBITS"},{"index":36,"name":"negative-bss-address","expected_result":"REFUSE","reason":"Unsigned bounded fields.","expected_exception_message":"BSS zero source is not exactly allocated writable SHT_NOBITS"},{"index":37,"name":"empty-bss","expected_result":"REFUSE","reason":"Nonempty section required.","expected_exception_message":"complete BSS zero target is outside its bounded nonempty section"},{"index":38,"name":"bss-wrap64","expected_result":"REFUSE","reason":"Section end bounded by width.","expected_exception_message":"complete BSS zero target is outside its bounded nonempty section"},{"index":39,"name":"noninteger-bss-flags","expected_result":"REFUSE","reason":"Exact integer fields.","expected_exception_message":"BSS zero source is not exactly allocated writable SHT_NOBITS"},{"index":40,"name":"owner-executable","expected_result":"REFUSE","reason":"Exact RW without PF_X.","expected_exception_message":"complete BSS and target are not entirely in the original RW non-executable zero tail"},{"index":41,"name":"owner-readonly","expected_result":"REFUSE","reason":"Exact RW owner.","expected_exception_message":"complete BSS and target are not entirely in the original RW non-executable zero tail"},{"index":42,"name":"owner-not-identity","expected_result":"REFUSE","reason":"Physical and virtual start equal.","expected_exception_message":"BSS zero load is not identity mapped or has invalid file/memory extents"},{"index":43,"name":"file-size-exceeds-memory","expected_result":"REFUSE","reason":"File size may not exceed memory.","expected_exception_message":"BSS zero load is not identity mapped or has invalid file/memory extents"},{"index":44,"name":"negative-file-size","expected_result":"REFUSE","reason":"Unsigned filesz.","expected_exception_message":"BSS zero load fields are not bounded unsigned ELF integers"},{"index":45,"name":"negative-memory-size","expected_result":"REFUSE","reason":"Unsigned memsz.","expected_exception_message":"BSS zero load fields are not bounded unsigned ELF integers"},{"index":46,"name":"negative-owner-start","expected_result":"REFUSE","reason":"Unsigned start.","expected_exception_message":"BSS zero load fields are not bounded unsigned ELF integers"},{"index":47,"name":"owner-memory-wrap64","expected_result":"REFUSE","reason":"Load end bounded by width.","expected_exception_message":"BSS zero load is not identity mapped or has invalid file/memory extents"},{"index":48,"name":"boolean-file-size","expected_result":"REFUSE","reason":"Exact integer filesz.","expected_exception_message":"BSS zero load fields are not bounded unsigned ELF integers"},{"index":49,"name":"string-file-size","expected_result":"REFUSE","reason":"Exact integer filesz.","expected_exception_message":"BSS zero load fields are not bounded unsigned ELF integers"},{"index":50,"name":"whole-bss-partly-file-backed","expected_result":"REFUSE","reason":"Target fits zero tail but earlier BSS bytes do not; must refuse.","expected_exception_message":"complete BSS and target are not entirely in the original RW non-executable zero tail"},{"index":51,"name":"whole-bss-outside-owner","expected_result":"REFUSE","reason":"Target fits owner but full BSS does not; must refuse.","expected_exception_message":"complete BSS has no unique identity-mapped load owner"},{"index":52,"name":"missing-owner","expected_result":"REFUSE","reason":"Unique owner absent.","expected_exception_message":"complete BSS has no unique identity-mapped load owner"},{"index":53,"name":"duplicate-owner","expected_result":"REFUSE","reason":"Two full owners refused.","expected_exception_message":"complete BSS has no unique identity-mapped load owner"},{"index":54,"name":"overlapping-load-inside-bss","expected_result":"REFUSE","reason":"Partial competing load overlaps entire-section interval.","expected_exception_message":"another PT_LOAD overlaps the complete BSS zero interval"},{"index":55,"name":"overlapping-load-across-bss-start","expected_result":"REFUSE","reason":"Partial competing load crossing start refused.","expected_exception_message":"another PT_LOAD overlaps the complete BSS zero interval"},{"index":56,"name":"allocated-file-section-inside-bss","expected_result":"REFUSE","reason":"Allocated file-backed overlap refused.","expected_exception_message":"allocated file-backed section overlaps the complete BSS zero interval: .bad"},{"index":57,"name":"allocated-file-section-across-start","expected_result":"REFUSE","reason":"Partial file-backed overlap refused.","expected_exception_message":"allocated file-backed section overlaps the complete BSS zero interval: .bad"},{"index":58,"name":"allocated-file-section-wrap64","expected_result":"REFUSE","reason":"Allocated file-backed extent overflow refused.","expected_exception_message":"allocated file-backed section overlaps the complete BSS zero interval: .bad"},{"index":59,"name":"invalid-section-inventory","expected_result":"REFUSE","reason":"Complete section mapping required.","expected_exception_message":"BSS zero proof lacks the complete parsed section/load inventory"},{"index":60,"name":"invalid-segment-inventory","expected_result":"REFUSE","reason":"Complete segment list required.","expected_exception_message":"BSS zero proof lacks the complete parsed section/load inventory"}]''')
NODE_PINS = {
    "ProofError": (38, "461c31db34a9966e4fcb3312f90c0801151f714f560f4c1b0548138046d46ead"),
    "require": (88, "159fa98b3fe46dab6eb7f31d224b1bcc5721b8521d9274e5ee87967519618eae"),
    "bss_initial_zero": (3920, "46f4dda63cbda9d2da4c1e189a466ef42e6c681688e37584fdfca1eec6839cd0"),
}
HELPER_SLICE_BYTES = 3922
HELPER_SLICE_SHA256 = "f0f2f653a42f6281199fe5f7edd2848cf11b44dfe87e897fceb85edbd34842ed"
MAX_INPUT_BYTES = 1024 * 1024
SCOPE = {
    "synthetic_metadata_only": True, "source_module_imports": 0,
    "external_compiler_executions": 0, "hia_compiler_executions": 0,
    "native_library_loads": 0, "native_subject_entries": 0,
    "privileged_entries": 0, "guest_executions": 0, "subprocess_executions": 0,
    "real_elf_parses": 0, "file_backed_bss_bytes_read": 0, "live_memory_reads": 0,
    "physical_memory_accesses": 0, "loader_compliance_observed": False,
    "actual_memory_zero_observed": False, "actual_mapping_permissions_observed": False,
    "whole_image_qualified": False, "runtime_qualified": False,
    "native_stack_qualified": False,
    "original_three_static_failures_remain_failures": True,
    "no_repository_module_top_level_execution": True,
    "python_ast_materialization_is_not_an_external_compiler": True,
    "extracted_python_definitions_only": ["ProofError", "require", "bss_initial_zero"],
}


class ValidationError(ValueError):
    pass


def demand(condition, message):
    if not condition:
        raise ValidationError(message)


def identity(raw):
    demand(type(raw) is bytes, "identity requires exact bytes")
    return {
        "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
        "git_blob_sha1": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest(),
    }


def canonical(value):
    return (json.dumps(value, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n").encode("utf-8")


def durable_bytes(path, raw, *, new=False):
    with path.open("xb" if new else "wb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    demand(path.read_bytes() == raw, "written bytes changed: " + str(path))


def write_json(path, value):
    raw = canonical(value)
    temporary = path.with_name(path.name + ".writing")
    durable_bytes(temporary, raw)
    temporary.replace(path)
    demand(path.read_bytes() == raw, "JSON readback changed: " + str(path))


def append_event(stream, value):
    raw = (json.dumps(value, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n").encode("utf-8")
    stream.write(raw)
    stream.flush()
    os.fsync(stream.fileno())


def exception_record(error):
    return {"type": type(error).__name__, "module": type(error).__module__,
            "message": str(error), "repr": repr(error), "traceback": traceback.format_exc()}


def strict_json(raw):
    def unique_object(pairs):
        value = {}
        for key, item in pairs:
            demand(key not in value, "duplicate JSON key: " + key)
            value[key] = item
        return value

    def invalid_constant(value):
        raise ValidationError("nonfinite JSON numeric constant: " + value)

    return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object,
                      parse_constant=invalid_constant)


def read_pinned(path, pin):
    demand(path.is_file(), "missing input: " + str(path))
    demand(path.stat().st_size == pin["bytes"] <= MAX_INPUT_BYTES,
           "input byte size differs: " + str(path))
    raw = path.read_bytes()
    demand(identity(raw) == {key: pin[key] for key in ("bytes", "sha256", "git_blob_sha1")},
           "complete input identity differs: " + str(path))
    return raw


def exact_definition(text, parsed, name, kind):
    selected = [node for node in parsed.body if isinstance(node, (ast.FunctionDef, ast.ClassDef))
                and node.name == name]
    demand(len(selected) == 1 and type(selected[0]) is kind,
           "missing, duplicate or wrong definition: " + name)
    node = selected[0]
    demand(not node.decorator_list and node.col_offset == 0, "decorated/nested definition: " + name)
    piece = ast.get_source_segment(text, node)
    demand(type(piece) is str, "AST definition lacks original source: " + name)
    raw = piece.encode("utf-8")
    size, digest = NODE_PINS[name]
    demand(len(raw) == size and identity(raw)["sha256"] == digest,
           "complete AST definition bytes differ: " + name)
    return node, piece, {"name": name, "first_line": node.lineno,
                         "last_line": node.end_lineno, **identity(raw)}


def check_pure_ast(module):
    allowed = {
        "Module", "ClassDef", "FunctionDef", "arguments", "arg", "Pass",
        "If", "Raise", "Call", "Name", "Load", "Store", "Constant", "Return",
        "Assign", "Expr", "Compare", "BoolOp", "UnaryOp", "BinOp", "For",
        "Continue", "List", "Tuple", "ListComp", "GeneratorExp", "comprehension",
        "Subscript", "Attribute", "And", "Or", "Not", "LShift", "Add",
        "BitAnd", "Eq", "NotEq", "Lt", "LtE", "Gt", "GtE", "In", "NotIn", "Is",
    }
    calls, attributes, kinds = Counter(), Counter(), Counter()
    for node in ast.walk(module):
        kind = type(node).__name__
        demand(kind in allowed, "unexpected executable AST node: " + kind)
        kinds[kind] += 1
        if isinstance(node, ast.Name):
            demand(not node.id.startswith("__"), "dunder name in extracted AST")
        if isinstance(node, ast.Attribute):
            demand(node.attr in ("get", "append", "items") and isinstance(node.ctx, ast.Load),
                   "unexpected attribute in extracted AST: " + node.attr)
            attributes[node.attr] += 1
        if isinstance(node, ast.Call):
            demand(not node.keywords, "keyword/unpacked call in extracted AST")
            if isinstance(node.func, ast.Name):
                demand(node.func.id in ("require", "type", "all", "len", "enumerate", "ProofError"),
                       "unexpected direct call in extracted AST: " + node.func.id)
                calls[node.func.id] += 1
            else:
                demand(isinstance(node.func, ast.Attribute) and node.func.attr in ("get", "append", "items"),
                       "unexpected indirect call in extracted AST")
                calls["." + node.func.attr] += 1
    return {"node_kinds": dict(sorted(kinds.items())), "call_syntax": dict(sorted(calls.items())),
            "attribute_syntax": dict(sorted(attributes.items())), "imports": 0,
            "source_hashes_and_definition_hashes_checked": True}


def extract_helper(source_raw, dependency_raw, output):
    source_text, dependency_text = source_raw.decode("utf-8"), dependency_raw.decode("utf-8")
    source_ast = ast.parse(source_text, filename=INPUT_PINS[0]["path"], mode="exec")
    dependency_ast = ast.parse(dependency_text, filename=INPUT_PINS[1]["path"], mode="exec")
    cls, cls_text, cls_record = exact_definition(dependency_text, dependency_ast, "ProofError", ast.ClassDef)
    req, req_text, req_record = exact_definition(dependency_text, dependency_ast, "require", ast.FunctionDef)
    helper, helper_text, helper_record = exact_definition(source_text, source_ast, "bss_initial_zero", ast.FunctionDef)
    start = source_text.index("def bss_initial_zero(")
    finish = source_text.index("\ndef ", start + 1)
    original_slice = source_text[start:finish].encode("utf-8")
    demand(len(original_slice) == HELPER_SLICE_BYTES
           and identity(original_slice)["sha256"] == HELPER_SLICE_SHA256,
           "original full helper slice, including its separator, changed")
    demand(helper_text == source_text[start:finish].rstrip(),
           "AST helper and full source slice disagree")
    demand([arg.arg for arg in req.args.args] == ["condition", "message"]
           and [arg.arg for arg in helper.args.args] == ["image", "address", "size"],
           "pure callable signature differs")
    demand(len(cls.bases) == 1 and isinstance(cls.bases[0], ast.Name)
           and cls.bases[0].id == "ValueError" and not cls.keywords,
           "pure error class differs")
    module = ast.Module(body=[cls, req, helper], type_ignores=[])
    whitelist = check_pure_ast(module)
    extracted = (cls_text + "\n\n\n" + req_text + "\n\n\n" + helper_text + "\n").encode("utf-8")
    durable_bytes(output / "extracted-pure-definitions.py", extracted, new=True)
    extraction = {
        "original_source_commit": SOURCE_COMMIT,
        "definitions": [cls_record, req_record, helper_record],
        "original_helper_slice": identity(original_slice), "saved_definitions": identity(extracted),
        "executable_ast": whitelist, "source_top_level_statements_not_selected": True,
        "repository_import_statements_not_selected": True,
        "only_python_builtin_ast_compilation": True, "full_helper_body_unmodified": True,
        "full_require_body_unmodified": True, "full_ProofError_body_unmodified": True,
    }
    write_json(output / "extraction.json", extraction)
    safe_builtins = {
        "__build_class__": builtins.__build_class__, "ValueError": ValueError,
        "type": type, "int": int, "dict": dict, "list": list, "all": all,
        "len": len, "enumerate": enumerate,
    }
    namespace = {"__builtins__": safe_builtins, "__name__": "tls_bss_metadata_extraction"}
    # This is Python AST materialization, never an external/native compiler.
    code = compile(module, "<pinned-pure-bss-metadata-definitions>", "exec",
                   dont_inherit=True, optimize=0)
    exec(code, namespace, namespace)
    demand(set(namespace) == {"__builtins__", "__name__", "ProofError", "require", "bss_initial_zero"},
           "unexpected extracted namespace")
    demand(namespace["require"].__globals__ is namespace
           and namespace["bss_initial_zero"].__globals__ is namespace,
           "pure dependency is not bound to the isolated helper")
    return namespace["bss_initial_zero"], namespace["ProofError"], extraction


def decode_patch_value(value):
    if type(value) is dict:
        if set(value) == {"integer_decimal"}:
            decimal = value["integer_decimal"]
            demand(type(decimal) is str and re.fullmatch(r"-?(0|[1-9][0-9]*)", decimal) is not None,
                   "invalid exact integer wrapper")
            number = int(decimal)
            demand(str(number) == decimal, "noncanonical exact integer wrapper")
            return number
        return {key: decode_patch_value(item) for key, item in value.items()}
    if type(value) is list:
        return [decode_patch_value(item) for item in value]
    demand(type(value) in (type(None), bool, int, float, str), "non-JSON patch value")
    return value


def child(container, key):
    if type(container) is dict:
        demand(type(key) is str and key in container, "missing exact mapping patch key")
    else:
        demand(type(container) is list and type(key) is int and 0 <= key < len(container),
               "invalid exact list patch index")
    return container[key]


def materialize(base, patches):
    # Fresh dictionaries/lists and exact integer wrappers for every case.
    # No model/native helper or object is used to apply patches.
    value = decode_patch_value(base)
    for patch in patches:
        operation, path = patch["operation"], patch["path"]
        demand(operation in ("set", "delete", "append") and type(path) is list and path,
               "invalid metadata patch operation/path")
        demand(set(patch) == ({"operation", "path"} if operation == "delete"
                             else {"operation", "path", "value"}),
               "unexpected metadata patch fields")
        parent = value
        for key in path[:-1]:
            parent = child(parent, key)
        key = path[-1]
        if operation == "append":
            target = child(parent, key)
            demand(type(target) is list, "append patch needs a list")
            target.append(decode_patch_value(patch["value"]))
        elif operation == "delete":
            child(parent, key)
            del parent[key]
        else:
            if type(parent) is dict:
                demand(type(key) is str, "set patch needs an exact mapping key")
            else:
                demand(type(parent) is list and type(key) is int and 0 <= key < len(parent),
                       "set patch needs an existing list index")
            parent[key] = decode_patch_value(patch["value"])
    demand(type(value) is dict and set(value) == {"image", "address", "size"},
           "case must have exactly the three predicate arguments")
    return value


def check_design(document):
    demand(document["schema"] == CASE_SCHEMA and document["status"] == "DESIGNED_NOT_EXECUTED",
           "case-file schema or authored status changed")
    demand(document["base_source"] == "e78209c921a60287c8f4548c0891d72ca0a34123"
           and document["helper_source"] == INPUT_PINS[0]["path"], "case provenance changed")
    demand(document["helper"] == {"name": "bss_initial_zero", "bytes": HELPER_SLICE_BYTES,
                                  "sha256": HELPER_SLICE_SHA256}, "case helper identity changed")
    demand((document["designed_cases"], document["designed_acceptances"], document["designed_refusals"])
           == (61, 15, 46), "authored inventory changed")
    demand(all(document[name] == 0 for name in ("predicate_executions", "native_executions", "guest_executions")),
           "authored counts are not zero")
    rows = document["cases"]
    demand(type(rows) is list and len(rows) == len(EXPECTED_CONTRACT) == 61,
           "complete 61-case inventory required")
    demand(len({row["name"] for row in rows}) == 61, "duplicate case names")
    demand(Counter(row["expected_result"] for row in rows) == {"True": 15, "REFUSE": 46},
           "accept/refuse design differs")
    for index, (row, expected) in enumerate(zip(rows, EXPECTED_CONTRACT, strict=True)):
        demand(set(row) == {"name", "expected_result", "patches", "reason", "executed"}
               and row["executed"] is False, "authored row fields/status changed")
        demand(expected["index"] == index
               and all(row[key] == expected[key] for key in ("name", "expected_result", "reason")),
               "pinned name/result/reason differs at case " + str(index))
        demand((expected["expected_exception_message"] is None) == (row["expected_result"] == "True"),
               "pinned refusal-message contract inconsistent")
    return rows


def run_case(index, row, expected, base, helper, proof_error, output, journal, report):
    result = {
        "index": index, "name": row["name"], "status": "FAIL",
        "expected_result": expected["expected_result"], "expected_reason": expected["reason"],
        "expected_exception_message": expected["expected_exception_message"],
        "predicate_call_attempted": False, "predicate_completed": False,
        "observed_result": "NOT_INVOKED", "observed_return": None, "exception": None,
        "metadata_unchanged": False, "validation_errors": [],
    }
    case_path = output / "cases" / (f"{index:03d}-" + row["name"] + ".json")
    try:
        supplied = materialize(base, row["patches"])
        before = canonical(supplied)
        result["input_metadata"] = strict_json(before)
        result["input_metadata_identity"] = identity(before)
        append_event(journal, {"stage": "before", "index": index, "name": row["name"],
                               "arguments": supplied, "identity": identity(before)})
        report["predicate_invocation_attempts"] += 1
        report["last_attempted_case"] = index
        result["predicate_call_attempted"] = True
        write_json(output / "report.json", report)
        try:
            actual = helper(supplied["image"], supplied["address"], supplied["size"])
        except proof_error as error:
            result["observed_result"] = "REFUSE"
            result["exception"] = exception_record(error)
            if type(error) is not proof_error:
                result["validation_errors"].append("refusal is not the exact extracted ProofError")
        except Exception as error:
            result["observed_result"] = "UNEXPECTED_EXCEPTION"
            result["exception"] = exception_record(error)
        except BaseException as error:
            result["observed_result"] = "INTERRUPTED"
            result["exception"] = exception_record(error)
            raise
        else:
            result["observed_result"] = "True" if actual is True else "UNEXPECTED_RETURN"
            result["observed_return"] = {"type": type(actual).__name__, "repr": repr(actual)}
        result["predicate_completed"] = True
        report["completed_predicate_calls"] += 1
        after = canonical(supplied)
        result["after_metadata"] = strict_json(after)
        result["after_metadata_identity"] = identity(after)
        result["metadata_unchanged"] = after == before
        # The actual return/refusal/exception is persisted before comparing
        # it with the expected result or exact first refusal message.
        append_event(journal, {"stage": "observed_before_validation", **result})
        write_json(case_path, result)
        if not result["metadata_unchanged"]:
            result["validation_errors"].append("pure helper changed its numeric metadata")
        if result["observed_result"] != expected["expected_result"]:
            result["validation_errors"].append("actual result does not match pinned expected result")
        if expected["expected_result"] == "REFUSE":
            if (result["exception"] is None
                    or result["exception"]["message"] != expected["expected_exception_message"]
                    or result["exception"]["type"] != "ProofError"
                    or result["exception"]["module"] != "tls_bss_metadata_extraction"):
                result["validation_errors"].append("first actual refusal does not match the exact pinned reason")
        elif result["exception"] is not None or result["observed_return"] != {"type": "bool", "repr": "True"}:
            result["validation_errors"].append("acceptance must be exact True with no exception")
        if not result["validation_errors"]:
            result["status"] = "PASS"
    except Exception as error:
        result["harness_exception"] = exception_record(error)
        result["validation_errors"].append("case construction or validation raised unexpectedly")
    finally:
        # Interruptions leave a FAIL case and propagate; they cannot count as
        # expected refusals or be ignored by a subsequent PASS.
        write_json(case_path, result)
        append_event(journal, {"stage": "validated", **result})
    return result


def verify_journal(path, results):
    with path.open("rb") as stream:
        events = [strict_json(line) for line in stream]
    expected_order = [(index, stage) for index in range(61)
                      for stage in ("before", "observed_before_validation", "validated")]
    demand([(row["index"], row["stage"]) for row in events] == expected_order,
           "complete journal order/count differs")
    for index, actual in enumerate(results):
        before, observed, validated = events[3 * index:3 * index + 3]
        demand(before["name"] == observed["name"] == validated["name"] == actual["name"],
               "journal name differs")
        demand(canonical(before["arguments"]) == canonical(observed["input_metadata"])
               == canonical(actual["input_metadata"]), "journal complete input metadata differs")
        demand(before["identity"] == observed["input_metadata_identity"]
               == identity(canonical(before["arguments"])), "journal input identity differs")
        demand(observed["observed_result"] == actual["observed_result"]
               and observed["observed_return"] == actual["observed_return"]
               and observed["exception"] == actual["exception"], "journal actual observation differs")
        demand(canonical(observed["after_metadata"]) == canonical(actual["after_metadata"]),
               "journal complete after metadata differs")
        demand(observed["after_metadata_identity"] == actual["after_metadata_identity"]
               == identity(canonical(observed["after_metadata"])),
               "journal after identity differs")
        demand(observed["metadata_unchanged"] is actual["metadata_unchanged"] is True
               and canonical(before["arguments"]) == canonical(observed["after_metadata"]),
               "journal exact unchanged metadata differs")
        demand(observed["predicate_call_attempted"] is observed["predicate_completed"] is True,
               "journal lacks a completed predicate call")
        demand(canonical({key: value for key, value in validated.items() if key != "stage"})
               == canonical(actual), "journal final case differs")
    return {"status": "PASS", "events": len(events), "complete_cases": len(results),
            "additional_predicate_calls": 0, "additional_native_calls": 0}


def verify_outputs(output):
    rows = {}
    for path in sorted(output.rglob("*")):
        if path.is_file() and path.name not in ("report.json", "output-inventory.json"):
            demand(not path.is_symlink(), "output symlink is not admitted")
            raw = path.read_bytes()
            rows[path.relative_to(output).as_posix()] = identity(raw)
    write_json(output / "output-inventory.json", rows)
    demand(strict_json((output / "output-inventory.json").read_bytes()) == rows,
           "output inventory readback differs")
    for name, wanted in rows.items():
        demand(identity((output / name).read_bytes()) == wanted,
               "complete output readback changed: " + name)
    return {
        "inventory": identity((output / "output-inventory.json").read_bytes()),
        "files_reread": len(rows), "bytes_reread": sum(row["bytes"] for row in rows.values()),
        "report_and_inventory_not_in_their_own_inventory": True,
    }


def run(args):
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)
    (output / "inputs").mkdir()
    (output / "cases").mkdir()
    report = {
        "schema": SCHEMA, "status": "FAIL", "phase": "preflight",
        "source_commit": SOURCE_COMMIT, "output": str(output),
        "expected_cases": 61, "expected_acceptances": 15, "expected_refusals": 46,
        "predicate_invocation_attempts": 0, "completed_predicate_calls": 0,
        "completed_case_records": 0, "case_validation_passes": 0, "case_validation_failures": 0,
        "last_attempted_case": None, "python_extraction_attempts": 0,
        "completed_python_ast_materializations": 0, "complete_source_readback": False,
        "count_boundary": "attempts are persisted immediately before calls; only returned or raised calls are completed",
        "validator_identity_requires_external_binding_to_published_script": True,
        "scope": dict(SCOPE),
    }
    write_json(output / "report.json", report)
    originals, results = [], []
    try:
        paths = (args.source.resolve(), args.dependency_source.resolve(), args.cases.resolve())
        names = ("observer.py", "pure-dependency-source.py", "metadata-cases.json")
        report["source_inputs"] = {}
        for path, name, pin in zip(paths, names, INPUT_PINS, strict=True):
            raw = read_pinned(path, pin)
            originals.append((path, raw))
            durable_bytes(output / "inputs" / name, raw, new=True)
            report["source_inputs"][pin["name"]] = {
                "provided_path": str(path), "repository_path": pin["path"], **identity(raw),
                "saved_path": "inputs/" + name,
            }
        own_path = Path(__file__).resolve()
        demand(own_path.stat().st_size <= MAX_INPUT_BYTES, "validator source exceeds size bound")
        own_raw = own_path.read_bytes()
        originals.append((own_path, own_raw))
        durable_bytes(output / "inputs" / "validator.py", own_raw, new=True)
        report["validator"] = {"path": str(own_path), **identity(own_raw)}
        report["python"] = {
            "executable": str(Path(sys.executable).resolve()), "version": sys.version,
            "isolated": sys.flags.isolated, "no_site": sys.flags.no_site,
            "dont_write_bytecode": sys.flags.dont_write_bytecode,
        }
        demand(sys.flags.isolated == sys.flags.no_site == sys.flags.dont_write_bytecode == 1,
               "invoke this verifier with Python -I -S -B")
        document = strict_json(originals[2][1])
        rows = check_design(document)
        document_before = canonical(document)
        write_json(output / "expected-contract.json", EXPECTED_CONTRACT)
        report["python_extraction_attempts"] = 1
        write_json(output / "report.json", report)
        helper, proof_error, extraction = extract_helper(originals[0][1], originals[1][1], output)
        report["completed_python_ast_materializations"] = 1
        report["extraction"] = extraction
        report["phase"] = "61-synthetic-metadata-cases"
        write_json(output / "report.json", report)
        with (output / "journal.jsonl").open("xb") as journal:
            for index, (row, expected) in enumerate(zip(rows, EXPECTED_CONTRACT, strict=True)):
                result = run_case(index, row, expected, document["base"], helper, proof_error,
                                  output, journal, report)
                results.append(result)
                report["completed_case_records"] = len(results)
                report["case_validation_passes"] += int(result["status"] == "PASS")
                report["case_validation_failures"] += int(result["status"] != "PASS")
                write_json(output / "report.json", report)
        report["phase"] = "complete-independent-readback"
        report["observed_counts"] = dict(sorted(Counter(row["observed_result"] for row in results).items()))
        report["failure_case_indices"] = [row["index"] for row in results if row["status"] != "PASS"]
        report["all_cases"] = [
            {"index": row["index"], "name": row["name"], "status": row["status"],
             "observed_result": row["observed_result"], "expected_reason": row["expected_reason"],
             "expected_exception_message": row["expected_exception_message"]}
            for row in results]
        write_json(output / "report.json", report)
        demand(report["completed_case_records"] == report["completed_predicate_calls"]
               == report["predicate_invocation_attempts"] == 61, "complete 61-call boundary not reached")
        demand(report["case_validation_passes"] == 61 and report["case_validation_failures"] == 0,
               "one or more synthetic cases failed; all case records are retained")
        demand(report["observed_counts"] == {"REFUSE": 46, "True": 15},
               "actual accepted/refused inventory differs")
        demand(canonical(document) == document_before, "case source data was mutated")
        for result in results:
            name = f'{result["index"]:03d}-{result["name"]}.json'
            demand((output / "cases" / name).read_bytes() == canonical(result),
                   "complete saved case bytes differ")
        report["journal_readback"] = verify_journal(output / "journal.jsonl", results)
        for path, original in originals:
            demand(path.read_bytes() == original, "complete source bytes changed during validation")
        for row in report["source_inputs"].values():
            demand(identity((output / row["saved_path"]).read_bytes())
                   == {key: row[key] for key in ("bytes", "sha256", "git_blob_sha1")},
                   "saved source identity changed")
        demand((output / "inputs" / "validator.py").read_bytes() == own_raw,
               "saved validator identity changed")
        report["complete_source_readback"] = True
        report["output_readback"] = verify_outputs(output)
        report.update(status="PASS", phase="complete")
        write_json(output / "report.json", report)
        demand(strict_json((output / "report.json").read_bytes()) == report,
               "final report complete readback differs")
    except BaseException as error:
        report.update(status="FAIL", phase="failed", failure=exception_record(error))
        try:
            report["partial_output_readback"] = verify_outputs(output)
        except BaseException as preservation_error:
            report["preservation_failure"] = exception_record(preservation_error)
        write_json(output / "report.json", report)
        raise
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--dependency-source", type=Path, required=True)
    parser.add_argument("--cases", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    report = run(parser.parse_args())
    print(json.dumps({"schema": report["schema"], "status": report["status"],
                      "output": report["output"], "completed_predicate_calls": report["completed_predicate_calls"],
                      "observed_counts": report["observed_counts"], "scope": report["scope"]}, sort_keys=True))


if __name__ == "__main__":
    main()
