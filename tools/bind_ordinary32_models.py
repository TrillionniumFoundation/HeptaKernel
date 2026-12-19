#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind the fixed ordinary32 pure model closure without importing old modules.

SOURCE IMPLEMENTATION: no model run is evidenced merely by this file.
Use with bind_models(repo) as binding. The caller owns model callbacks, case
budgets, process lifetime, and retention of the final binding receipt.
"""
from __future__ import annotations

import __future__
import ast
import builtins
import collections
import copy
import dataclasses
import hashlib
import itertools
import json
import operator
import os
from pathlib import Path
import random
import stat
import struct
import symtable
import sys
import types

PLAN = {
    "path": "validation/ordinary32-model-source-closure-8180/dependency-plan.json",
    "bytes": 44032,
    "sha256": "f2c382700ce62c9b4a754cc8bfb90231e145cadf978796f0b8570eae1f66b58c",
    "git_blob": "33c31f571b0441bc07d076f86946f44c9e68e240",
}
SELF_PATH = "tools/bind_ordinary32_models.py"
COUNTS = {"source_files": 22, "source_bytes": 349033, "functions": 63,
          "classes": 9, "assignment_target_groups": 43,
          "cross_module_bindings": 42, "referenced_project_attributes": 76}
ORDER = (
    "native_io", "frame_constants", "open_model", "pio_model", "seek_model",
    "truncate_model", "replace_model", "otrunc_model", "duplicate_model",
    "open_expectation", "close_range_model", "model_api", "host", "raw",
    "sequence", "truncate_api", "path_model", "component", "qualify_process",
    "qualify_frame_fstat", "qualify_frame_path_stat", "qualify_frame_newfstatat",
)
MODEL_EXPORTS = {
    "host": ("imported_model", "canonical", "namespace", "words"),
    "raw": ("RAW_ORDER", "SAVED_ORDER", "SEEDS"),
    "model_api": ("model_result",),
    "sequence": ("sequence",),
    "qualify_process": ("qualify_process",),
    "qualify_frame_fstat": ("qualify_frame_fstat",),
    "qualify_frame_path_stat": ("qualify_frame_path_stat",),
    "qualify_frame_newfstatat": ("qualify_frame_newfstatat",),
}
BUILTIN_NAMES = (
    "__build_class__", "abs", "all", "any", "bool", "bytearray", "bytes",
    "dict", "enumerate", "frozenset", "hex", "int", "isinstance", "issubclass",
    "iter", "len", "list", "map", "max", "min", "next", "object", "ord",
    "range", "repr", "reversed", "set", "slice", "sorted", "str", "sum",
    "super", "tuple", "type", "zip", "AssertionError", "AttributeError",
    "IndexError", "KeyError", "OverflowError", "RuntimeError", "StopIteration",
    "TypeError", "ValueError", "ZeroDivisionError", "NotImplementedError",
)
FORBIDDEN_NAMES = frozenset((
    "__import__", "__builtins__", "eval", "exec", "compile", "open", "input",
    "breakpoint", "globals", "locals", "vars", "getattr", "setattr", "delattr",
    "ctypes", "subprocess", "mmap", "importlib", "marshal", "pickle", "socket",
    "os", "sys",
))
FORBIDDEN_ATTRIBUTES = frozenset((
    "CDLL", "PyDLL", "LoadLibrary", "dlopen", "dlsym", "mmap", "mprotect",
    "system", "popen", "Popen", "fork", "spawn", "execv", "execve",
    "from_address", "addressof", "cast", "CFUNCTYPE", "memmove", "memset",
    "__globals__", "__code__", "__dict__", "__subclasses__", "__builtins__",
))
MAX_SOURCE = 128 << 10
MAX_PLAN = 64 << 10
MAX_AST_NODES = 30000
MAX_VERIFY_EVENTS = 64


class BindingError(ValueError):
    pass


def need(condition, message):
    if not condition:
        raise BindingError(message)


def identity(raw):
    need(type(raw) is bytes, "whole immutable input bytes")
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()}


def json_copy(value):
    return json.loads(json.dumps(value, sort_keys=True, ensure_ascii=False, allow_nan=False))


def unique_object(items):
    result = {}
    for key, value in items:
        need(key not in result, "unique manifest JSON keys")
        result[key] = value
    return result


def read_source(path, limit, expected=None):
    path = Path(path).absolute()
    need(path.resolve(strict=True) == path and not path.is_symlink(), "canonical no-symlink source path")
    before = path.lstat()
    need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and
         stat.S_IMODE(before.st_mode) == 0o644 and 0 < before.st_size <= limit,
         "bounded single-link mode-0644 source file")
    fields = lambda s: (s.st_dev, s.st_ino, s.st_mode, s.st_nlink, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        need(fields(os.fstat(fd)) == fields(before), "stable opened source")
        pieces, remaining = [], before.st_size
        while remaining:
            piece = os.read(fd, min(65536, remaining))
            need(piece, "complete source read")
            pieces.append(piece)
            remaining -= len(piece)
        need(os.read(fd, 1) == b"" and fields(os.fstat(fd)) == fields(before) == fields(path.lstat()),
             "whole source EOF and stable file identity")
        raw = b"".join(pieces)
    finally:
        os.close(fd)
    row = {"path": str(path), "mode": 0o644, "stat": list(fields(before)), **identity(raw)}
    if expected is not None:
        need(all(row[key] == expected[key] for key in ("bytes", "sha256", "git_blob")),
             "complete pinned source identity: " + str(path))
    return raw, row


def target_names(target):
    if type(target) is ast.Name:
        return [target.id]
    if type(target) in (ast.Tuple, ast.List):
        result = []
        for item in target.elts:
            names = target_names(item)
            if names is None:
                return None
            result.extend(names)
        return result
    return None


def statement_key(node):
    if type(node) in (ast.FunctionDef, ast.ClassDef):
        return (type(node).__name__, node.name)
    if type(node) is ast.Assign:
        names = []
        for target in node.targets:
            part = target_names(target)
            if part is None:
                return None
            names.extend(part)
        return ("Assign", *names)
    return None


def validate_plan(plan):
    need(type(plan) is dict and plan.get("schema") == "heptakernel.ordinary32-model-source-closure-plan.v1" and
         plan.get("status") == "READ_ONLY_SOURCE_CLOSURE_PLAN" and plan.get("counts") == COUNTS,
         "fixed source closure plan schema and counts")
    need(tuple(plan["binding_order"]) == ORDER and tuple(row["role"] for row in plan["modules"]) == ORDER,
         "fixed complete topological role order")
    need({row["role"]: tuple(row["symbols"]) for row in plan["top_level_exports"]} == MODEL_EXPORTS,
         "exact eight emitter role exports")
    previous, paths, sources, functions, classes, assignments, edges, attributes = set(), set(), 0, 0, 0, 0, 0, 0
    for row in plan["modules"]:
        role, source, select = row["role"], row["source"], row["select"]
        path = source["path"]
        need(type(path) is str and path.startswith("tests/") and path.endswith(".py") and
             "\\" not in path and all(part not in ("", ".", "..") for part in path.split("/")) and
             path not in paths and source["mode"] == "100644", "fixed unique ordinary source path/mode")
        paths.add(path)
        need(type(row["future_annotations"]) is bool, "explicit original future flag")
        functions += len(select["functions"])
        classes += len(select["classes"])
        assignments += len(select["assignment_target_groups"])
        sources += source["bytes"]
        for local, value in row["bindings"].items():
            need(local.isidentifier() and not local.startswith("__"), "ordinary dependency local")
            if type(value) is str:
                parts = value.split(".")
                need(len(parts) == 2, "one fixed dependency attribute")
                dependency, names = parts[0], [parts[1]]
            else:
                need(type(value) is dict and set(value) == {"module", "only"} and value["only"],
                     "explicit restricted project facade")
                dependency, names = value["module"], value["only"]
            need(dependency in previous and len(names) == len(set(names)) and
                 all(type(name) is str and name.isidentifier() for name in names), "closed ordered dependency")
            edges += 1
            attributes += len(names)
        previous.add(role)
    need((len(paths), sources, functions, classes, assignments, edges, attributes) ==
         (22, 349033, 63, 9, 43, 42, 76), "complete closure counts recomputed")
    component = next(row for row in plan["modules"] if row["role"] == "component")
    need(plan["fixed_oracle"]["source"] == component["source"] and
         plan["fixed_oracle"]["additional_oracle_files"] == [] and
         plan["fixed_oracle"]["must_retain_full_original_bytes"] is True and
         plan["fixed_oracle"]["substituting_selected_source_or_generated_module_is_invalid"] is True,
         "one full original component source oracle")
    return plan


def static_expression(node):
    """Only data expressions used at definition time; model bodies stay intact."""
    if type(node) is ast.Constant:
        value = node.value
        need(value is None or type(value) in (bool, int, str, bytes), "ordinary definition constant")
        if type(value) is int:
            need(value.bit_length() <= 128, "bounded definition integer")
        if type(value) in (str, bytes):
            need(len(value) <= 65536, "bounded definition string")
    elif type(node) is ast.Name:
        need(isinstance(node.ctx, ast.Load) and node.id not in FORBIDDEN_NAMES, "definition data name")
    elif type(node) is ast.Attribute:
        need(type(node.value) is ast.Name and node.attr not in FORBIDDEN_ATTRIBUTES and
             not node.attr.startswith("__"), "definition reads one reviewed dependency attribute")
        static_expression(node.value)
    elif type(node) in (ast.Tuple, ast.List, ast.Set):
        for value in node.elts:
            static_expression(value)
    elif type(node) is ast.Dict:
        need(all(key is not None for key in node.keys), "no unpacking in definition data")
        for value in node.keys + node.values:
            static_expression(value)
    elif type(node) is ast.UnaryOp:
        need(type(node.op) in (ast.UAdd, ast.USub, ast.Invert, ast.Not), "ordinary unary definition data")
        static_expression(node.operand)
    elif type(node) is ast.BinOp:
        need(type(node.op) in (ast.Add, ast.Sub, ast.Mult, ast.FloorDiv, ast.Mod,
                              ast.LShift, ast.RShift, ast.BitOr, ast.BitXor, ast.BitAnd),
             "ordinary integer definition expression")
        static_expression(node.left)
        static_expression(node.right)
    elif type(node) is ast.Subscript:
        static_expression(node.value)
        static_expression(node.slice)
    elif type(node) is ast.Call:
        need(type(node.func) is ast.Name and node.func.id == "dict" and not node.args and
             len(node.keywords) <= 128 and all(item.arg is not None for item in node.keywords),
             "only keyword data-dict construction in ordinary definitions")
        for item in node.keywords:
            static_expression(item.value)
    else:
        raise BindingError("unreviewed definition expression: " + type(node).__name__)


def function_header(node, future):
    need(not node.decorator_list and not getattr(node, "type_params", []), "undecorated ordinary model function")
    for value in node.args.defaults + [item for item in node.args.kw_defaults if item is not None]:
        static_expression(value)
    if not future:
        arguments = node.args.posonlyargs + node.args.args + node.args.kwonlyargs
        arguments += [item for item in (node.args.vararg, node.args.kwarg) if item is not None]
        for argument in arguments:
            if argument.annotation is not None:
                static_expression(argument.annotation)
        if node.returns is not None:
            static_expression(node.returns)


def class_header(node, role, future):
    need(not node.keywords and not getattr(node, "type_params", []) and
         all(type(base) is ast.Name for base in node.bases), "ordinary original class inheritance")
    for base in node.bases:
        static_expression(base)
    if node.decorator_list:
        need(role == "component" and node.name == "Case" and len(node.decorator_list) == 1,
             "only original Case decorator")
        decorator = node.decorator_list[0]
        need(type(decorator) is ast.Call and type(decorator.func) is ast.Name and
             decorator.func.id == "dataclass" and not decorator.args and
             len(decorator.keywords) == 1 and decorator.keywords[0].arg == "frozen" and
             type(decorator.keywords[0].value) is ast.Constant and decorator.keywords[0].value.value is True,
             "exact original frozen dataclass decorator")
    else:
        need(not (role == "component" and node.name == "Case"), "retain original Case decorator")
    for child in node.body:
        if type(child) is ast.FunctionDef:
            function_header(child, future)
        elif type(child) is ast.Assign:
            need(statement_key(child) is not None, "name-only class assignment")
            static_expression(child.value)
        elif type(child) is ast.AnnAssign:
            need(type(child.target) is ast.Name and role == "component" and node.name == "Case",
                 "only original Case annotated fields")
            if child.value is not None:
                static_expression(child.value)
            if not future:
                static_expression(child.annotation)
        else:
            need(type(child) is ast.Expr and type(child.value) is ast.Constant and
                 type(child.value.value) is str, "only model methods/data or class docstring")


def source_segment(raw, node):
    lines = raw.splitlines(keepends=True)
    start_line, start_column = node.lineno, node.col_offset
    if type(node) in (ast.FunctionDef, ast.ClassDef) and node.decorator_list:
        first = min(node.decorator_list, key=lambda item: (item.lineno, item.col_offset))
        start_line, start_column = first.lineno, max(0, first.col_offset - 1)
    need(1 <= start_line <= node.end_lineno <= len(lines), "whole original declaration source span")
    if start_line == node.end_lineno:
        return lines[start_line - 1][start_column:node.end_col_offset]
    return b"".join([lines[start_line - 1][start_column:],
                     *lines[start_line:node.end_lineno - 1],
                     lines[node.end_lineno - 1][:node.end_col_offset]])


def inspect_capabilities(unit, specification):
    role = specification["role"]
    capability_attributes = {
        "struct": {"pack", "pack_into", "unpack", "unpack_from"},
        "copy": {"deepcopy"}, "random": {"Random"}, "itertools": {"product"},
        "hashlib": {"sha256"}, "C": {"c_int64"},
    }
    for node in ast.walk(unit):
        need(type(node) not in (ast.Import, ast.ImportFrom, ast.AsyncFunctionDef, ast.AsyncFor,
                               ast.AsyncWith, ast.Await, ast.Global, ast.Nonlocal, ast.With),
             "no imports/process context/global mutation in selected model AST")
        if type(node) is ast.Name:
            need(node.id not in FORBIDDEN_NAMES, "no forbidden capability name in selected AST: " + node.id)
        if type(node) is ast.Attribute:
            need(node.attr not in FORBIDDEN_ATTRIBUTES and
                 (not node.attr.startswith("__") or node.attr in ("__file__", "__init__")),
                 "no native or reflective capability attribute in selected AST")
            if type(node.value) is ast.Name:
                root = node.value.id
                if root in specification["stdlib_capabilities"] and root in capability_attributes:
                    allowed = capability_attributes[root]
                    if root != "C":
                        allowed = set(specification["stdlib_capabilities"][root])
                    need(node.attr in allowed, "only explicit standard-library facade attributes")
                binding = specification["bindings"].get(root)
                if type(binding) is dict:
                    need(node.attr in binding["only"], "only explicit project facade attributes")
        if type(node) is ast.FunctionDef:
            function_header(node, specification["future_annotations"])
    path_calls = [node for node in ast.walk(unit) if type(node) is ast.Call and
                  type(node.func) is ast.Name and node.func.id == "Path"]
    cast_calls = [node for node in ast.walk(unit) if type(node) is ast.Call and
                  type(node.func) is ast.Attribute and type(node.func.value) is ast.Name and
                  node.func.value.id == "C"]
    need(len(path_calls) == (1 if role == "qualify_frame_newfstatat" else 0), "one fixed original oracle Path call")
    need(len(cast_calls) == (1 if role == "open_model" else 0), "one original pure signed-64 cast")
    if path_calls:
        call = path_calls[0]
        need(not call.keywords and len(call.args) == 1 and type(call.args[0]) is ast.Attribute and
             type(call.args[0].value) is ast.Name and call.args[0].value.id == "component" and
             call.args[0].attr == "__file__", "oracle Path takes only the fixed complete component source")
    if cast_calls:
        call = cast_calls[0]
        need(call.func.attr == "c_int64" and not call.keywords and len(call.args) == 1 and
             type(call.args[0]) is ast.Name and call.args[0].id == "x", "original signed conversion expression")


def globals_closed(unit, specification, filename, declared):
    allowed = set(BUILTIN_NAMES) | set(declared) | set(specification["bindings"]) | set(specification["stdlib_capabilities"])
    allowed |= {"__name__", "__file__", "__package__"}
    text = ast.unparse(unit)
    if specification["future_annotations"]:
        text = "from __future__ import annotations\n" + text
    need(len(text.encode("utf-8")) <= 4 * MAX_SOURCE, "bounded symbol-table analysis text")
    table = symtable.symtable(text, filename, "exec")
    pending, reads = [table], set()
    while pending:
        current = pending.pop()
        for symbol in current.get_symbols():
            if symbol.is_global() and symbol.is_referenced():
                name = symbol.get_name()
                need(name in allowed, "unbound selected global: " + specification["role"] + "." + name)
                reads.add(name)
        pending.extend(current.get_children())
    return sorted(reads)


def select_unit(raw, specification, filename):
    text = raw.decode("utf-8", errors="strict")
    need("\0" not in text, "ordinary UTF-8 source text")
    tree = ast.parse(text, filename=filename, mode="exec", type_comments=True)
    need(sum(1 for _ in ast.walk(tree)) <= MAX_AST_NODES, "bounded complete source AST")
    future_nodes = [node for node in tree.body if type(node) is ast.ImportFrom and node.module == "__future__"]
    need(len(future_nodes) == int(specification["future_annotations"]), "original future-annotations presence")
    for node in future_nodes:
        need(node.level == 0 and len(node.names) == 1 and node.names[0].name == "annotations" and
             node.names[0].asname is None, "only original annotations compiler semantic")
    wanted = []
    select = specification["select"]
    for node in select["functions"]:
        need(node == {"kind": "FunctionDef", "name": node["name"]}, "exact function selector")
        wanted.append(("FunctionDef", node["name"]))
    for node in select["classes"]:
        need(node == {"kind": "ClassDef", "name": node["name"], "include_decorators": True}, "whole decorated class selector")
        wanted.append(("ClassDef", node["name"]))
    for group in select["assignment_target_groups"]:
        need(type(group) is list and group and len(group) == len(set(group)) and
             all(type(name) is str and name.isidentifier() for name in group), "whole assignment selector")
        wanted.append(("Assign", *group))
    need(len(wanted) == len(set(wanted)), "unique selection keys")
    wanted = set(wanted)
    selected, seen, nodes, declared = [], set(), [], []
    for node in tree.body:
        key = statement_key(node)
        if key not in wanted:
            continue
        need(key not in seen, "one direct top-level match per selector")
        seen.add(key)
        selected.append(node)
        declared.extend(key[1:])
        if type(node) is ast.FunctionDef:
            function_header(node, specification["future_annotations"])
        elif type(node) is ast.ClassDef:
            class_header(node, specification["role"], specification["future_annotations"])
        else:
            if specification["role"] == "component" and key == ("Assign", "DIRTY"):
                reference = ast.parse("bytes((index * 37 + 19) % 255 + 1 for index in range(PAGE))", mode="eval").body
                need(ast.dump(node.value, include_attributes=False) == ast.dump(reference, include_attributes=False),
                     "original bounded 4096-byte DIRTY data expression")
                page = [item for item in tree.body if statement_key(item) == ("Assign", "BASE", "PAGE", "STAT")]
                need(len(page) == 1 and ast.literal_eval(page[0].value) == (0x600000, 4096, 144),
                     "fixed original DIRTY PAGE bound")
            else:
                static_expression(node.value)
        nodes.append({"selector": list(key), "start_line": min([node.lineno] +
                      [item.lineno for item in getattr(node, "decorator_list", [])]),
                      "end_line": node.end_lineno, "source_segment": identity(source_segment(raw, node)),
                      "ast_sha256": hashlib.sha256(ast.dump(node, include_attributes=False).encode("utf-8")).hexdigest()})
    need(seen == wanted and len(declared) == len(set(declared)), "complete exact selection without overwritten declarations")
    need(not (set(declared) & (set(specification["bindings"]) | set(specification["stdlib_capabilities"]))) and
         not (set(specification["bindings"]) & set(specification["stdlib_capabilities"])),
         "selected declarations and injected capabilities have distinct names")
    unit = ast.Module(body=selected, type_ignores=[])
    inspect_capabilities(unit, specification)
    global_reads = globals_closed(unit, specification, filename, declared)
    flags = __future__.annotations.compiler_flag if specification["future_annotations"] else 0
    code = compile(unit, filename, "exec", flags=flags, dont_inherit=True, optimize=0)
    need(bool(code.co_flags & __future__.annotations.compiler_flag) == specification["future_annotations"],
         "compiled original future semantic; never inherited from binder")
    return {"unit": unit, "code": code, "declared": declared,
            "receipt": {"role": specification["role"], "selection": nodes,
                        "global_reads": global_reads, "future_annotations": specification["future_annotations"],
                        "future_import_executed": False, "compile_dont_inherit": True, "compile_optimize": 0,
                        "whole_source_parsed": True, "original_AST_nodes_unchanged": True,
                        "imports_in_selected_unit": 0}}


class Facade:
    """A fixed set of data/model attributes; not a general Python sandbox."""
    __slots__ = ("_values",)

    def __init__(self, values):
        object.__setattr__(self, "_values", types.MappingProxyType(dict(values)))

    def __getattr__(self, name):
        try:
            return self._values[name]
        except KeyError:
            raise AttributeError(name) from None

    def __setattr__(self, name, value):
        raise AttributeError("read-only model facade")


class Signed64Value:
    __slots__ = ("value",)

    def __init__(self, value):
        bits = operator.index(value) & ((1 << 64) - 1)
        self.value = bits if bits < 1 << 63 else bits - (1 << 64)


class OracleSnapshotPath:
    __slots__ = ("_path", "_raw")

    def __init__(self, path, raw):
        self._path, self._raw = path, raw

    def resolve(self):
        return self

    def read_bytes(self):
        return self._raw

    def __str__(self):
        return self._path


def capabilities(specification, oracle_path, oracle_raw):
    result = {}
    modules = {"struct": struct, "copy": copy, "random": random, "itertools": itertools, "hashlib": hashlib}
    allowed = {"struct": {"pack", "pack_into", "unpack", "unpack_from"},
               "copy": {"deepcopy"}, "random": {"Random"}, "itertools": {"product"}, "hashlib": {"sha256"}}

    def fixed_path(value):
        need(type(value) is str and value == oracle_path, "Path adapter accepts only the complete verified oracle")
        return OracleSnapshotPath(oracle_path, oracle_raw)

    for name, members in specification["stdlib_capabilities"].items():
        if name in modules:
            need(type(members) is list and members and len(members) == len(set(members)) and
                 set(members) <= allowed[name], "explicit ordinary standard-library data capability")
            result[name] = Facade({member: getattr(modules[name], member) for member in members})
        elif name == "C":
            need(members == ["c_int64(value).value only; no pointer/load/call capability"] and
                 specification["role"] == "open_model", "only the pinned signed scalar cast")
            result[name] = Facade({"c_int64": Signed64Value})
        elif name == "Counter":
            need(members == ["collections.Counter"], "fixed Counter data class")
            result[name] = collections.Counter
        elif name == "dataclass":
            need(members == ["frozen=True decorator"] and specification["role"] == "component",
                 "fixed original Case dataclass decorator")
            result[name] = dataclasses.dataclass
        elif name == "Path":
            need(members == ["fixed component.__file__ .resolve().read_bytes() only"] and
                 specification["role"] == "qualify_frame_newfstatat", "fixed source-snapshot Path capability")
            result[name] = fixed_path
        else:
            raise BindingError("unknown model capability: " + name)
    return result


def verify_definitions(module, specification, prepared):
    namespace = module.__dict__
    classes, super_cells = [], []
    for node in prepared["unit"].body:
        if type(node) is ast.FunctionDef:
            value = namespace[node.name]
            need(type(value) is types.FunctionType and value.__module__ == module.__name__ and
                 value.__globals__ is namespace and value.__code__.co_filename == module.__file__,
                 "original function stays in its private source namespace")
        elif type(node) is ast.ClassDef:
            value = namespace[node.name]
            bases = tuple(namespace[base.id] for base in node.bases) if node.bases else (object,)
            need(type(value) is type and value.__module__ == module.__name__ and value.__bases__ == bases,
                 "whole class and original inheritance preserved")
            classes.append({"name": node.name, "module": module.__name__,
                            "bases": [base.__module__ + "." + base.__qualname__ for base in bases]})
            for method in node.body:
                if type(method) is not ast.FunctionDef:
                    continue
                uses_super = any(type(item) is ast.Call and type(item.func) is ast.Name and
                                 item.func.id == "super" and not item.args and not item.keywords
                                 for item in ast.walk(method))
                if uses_super:
                    function = value.__dict__[method.name]
                    cells = dict(zip(function.__code__.co_freevars, function.__closure__ or ()))
                    need("__class__" in cells and cells["__class__"].cell_contents is value,
                         "original zero-argument super class cell preserved")
                    super_cells.append(node.name + "." + method.name)
            if specification["role"] == "component" and node.name == "Case":
                need(dataclasses.is_dataclass(value) and value.__dataclass_params__.frozen is True and
                     tuple(field.name for field in dataclasses.fields(value)) ==
                     ("group", "label", "before", "known_status", "known_inode") and
                     all(type(annotation) is str for annotation in value.__annotations__.values()),
                     "original frozen Case dataclass fields and future annotations")
    return {"classes": classes, "zero_argument_super_cells": super_cells,
            "model_functions_invoked": 0, "model_instances_created": 0}


class ModelBinding:
    def __init__(self, repo):
        self._repo_argument = repo
        self._state = "NEW"
        self._snapshots = []
        self._modules = {}
        self._registered = {}
        self._models = {}
        self._prefix = "_heptakernel_ordinary32_models_" + format(id(self), "x")
        self._receipt = {
            "schema": "heptakernel.ordinary32-model-binding.v1",
            "status": "NOT_BOUND", "lifecycle": "NEW",
            "expected_plan": dict(PLAN), "expected_counts": dict(COUNTS),
            "inputs": [], "module_receipts": [], "input_readbacks": [],
            "model_functions_invoked_by_binder": 0, "model_instances_created_by_binder": 0,
            "original_project_module_imports": 0, "subject_library_loads_by_binder": 0,
            "compiler_subject_calls_by_binder": 0, "native_subject_calls_by_binder": 0,
            "guest_boots_by_binder": 0,
            "runtime_qualified": False, "full_linux_acceptance": "HOLD",
            "caller_callbacks_and_model_runs_not_evidenced_by_binding": True,
        }

    @property
    def receipt(self):
        return json_copy(self._receipt)

    @property
    def models(self):
        need(self._state == "ACTIVE", "models are available only inside the active binding context")
        self._check_registration()
        return dict(self._models)

    def _failure(self, phase, error):
        self._receipt["status"] = "FAIL"
        if "first_failure" not in self._receipt:
            self._receipt["first_failure"] = {"phase": phase, "type": type(error).__name__,
                                              "message": str(error)[:2000]}

    def _remember(self, key, path, limit, expected=None):
        raw, row = read_source(path, limit, expected)
        self._snapshots.append({"key": key, "path": path, "limit": limit, "raw": raw, "row": row})
        self._receipt["inputs"].append({"key": key, **row})
        return raw, row

    def _check_registration(self):
        for name, module in self._registered.items():
            need(sys.modules.get(name) is module, "private binding module identity unchanged: " + name)

    def _verify_inputs(self, phase):
        need(self._state in ("BINDING", "ACTIVE"), "input readback requires a live binding")
        need(len(self._receipt["input_readbacks"]) < MAX_VERIFY_EVENTS, "bounded explicit input readbacks")
        sequence = len(self._receipt["input_readbacks"])
        current_key = "private_modules"
        try:
            self._check_registration()
            rows = []
            for snapshot in self._snapshots:
                current_key = snapshot["key"]
                raw, row = read_source(snapshot["path"], snapshot["limit"])
                need(raw == snapshot["raw"] and row == snapshot["row"],
                     "whole source bytes, identity, mode and custody unchanged: " + current_key)
                rows.append({"key": current_key, **row})
            need(len(rows) == 24, "whole plan, binder and 22 source readbacks")
            encoded_rows = json.dumps(rows, sort_keys=True, ensure_ascii=False,
                                      separators=(",", ":"), allow_nan=False).encode("utf-8")
            result = {"schema": "heptakernel.ordinary32-model-input-readback.v1",
                      "status": "INPUTS_UNCHANGED", "sequence": sequence, "phase": phase,
                      "input_files": 24, "model_source_files": 22, "model_source_bytes": 349033,
                      "whole_inputs": rows, "whole_input_set_sha256": hashlib.sha256(encoded_rows).hexdigest(),
                      "all_sources_reread_to_EOF": True, "private_module_identities_unchanged": True}
            self._receipt["input_readbacks"].append({key: value for key, value in result.items() if key != "whole_inputs"})
            return result
        except BaseException as error:
            self._receipt["input_readbacks"].append({
                "schema": "heptakernel.ordinary32-model-input-readback.v1",
                "status": "FAIL", "sequence": sequence, "phase": phase, "input": current_key,
                "error": {"type": type(error).__name__, "message": str(error)[:2000]}})
            self._failure("input_readback", error)
            raise

    def verify_inputs(self):
        need(self._state == "ACTIVE", "verify_inputs requires an active binding")
        return self._verify_inputs("caller")

    def _bind(self):
        need(sys.platform.startswith("linux") and sys.implementation.name == "cpython" and
             sys.version_info[:2] in ((3, 11), (3, 12), (3, 13)), "reviewed Linux CPython 3.11/3.12/3.13 source binding")
        need(sys.flags.isolated and sys.flags.no_site and sys.flags.dont_write_bytecode and
             not sys.flags.optimize and __debug__, "use Python -I -S -B without optimization")
        repo = Path(self._repo_argument).absolute()
        need(repo.resolve(strict=True) == repo and repo.is_dir() and not repo.is_symlink(),
             "canonical repository directory")
        own_path = repo / SELF_PATH
        need(Path(__file__).absolute() == own_path and own_path.resolve(strict=True) == own_path,
             "binder loaded from the explicit repository source path")
        plan_raw, plan_row = self._remember("plan", repo / PLAN["path"], MAX_PLAN, PLAN)
        own_raw, own_row = self._remember("binder", own_path, MAX_SOURCE)
        plan = validate_plan(json.loads(plan_raw.decode("utf-8"), object_pairs_hook=unique_object))
        specifications = {row["role"]: row for row in plan["modules"]}
        sources, source_rows = {}, {}
        for role in ORDER:
            source = specifications[role]["source"]
            sources[role], source_rows[role] = self._remember(role, repo / source["path"], MAX_SOURCE, source)
        need(sum(len(raw) for raw in sources.values()) == 349033 and len(sources) == 22,
             "all complete original sources read before any declaration execution")
        self._receipt.update(
            interpreter={"implementation": sys.implementation.name, "version": sys.version,
                         "isolated": bool(sys.flags.isolated), "no_site": bool(sys.flags.no_site),
                         "dont_write_bytecode": bool(sys.flags.dont_write_bytecode),
                         "optimize": sys.flags.optimize},
            repository=str(repo), plan=plan_row, binder=own_row,
            all_original_sources_verified_before_definition_execution=True,
            original_source_files=22, original_source_bytes=349033,
            binding_order=list(ORDER), module_prefix=self._prefix,
            scalar_adapter={"binding": "open_model.C.c_int64(x).value",
                            "implementation": "operator.index(x), mask to64 bits, subtract2**64 when bit63 is set",
                            "ctypes_imported_by_binder": False, "c_uint64_required": False},
            oracle={"source": source_rows["component"], "binding": "component.__file__",
                    "Path_adapter": "exact canonical path -> already verified complete immutable source snapshot",
                    "original_oracle_function_unchanged": True, "selected_source_substitution": False,
                    "actual_disk_identity_rechecked_at_binding_exit": False},
        )
        prepared = {}
        for role in ORDER:
            prepared[role] = select_unit(sources[role], specifications[role], source_rows[role]["path"])
        self._receipt["all_selected_AST_and_global_closures_checked_before_definition_execution"] = True
        for role in ORDER:
            name = self._prefix + "_" + role
            need(name not in sys.modules, "fresh private model module name")
            module = types.ModuleType(name)
            self._modules[role] = module
            sys.modules[name] = module
            self._registered[name] = module
        builtins_map = {name: getattr(builtins, name) for name in BUILTIN_NAMES}
        for role in ORDER:
            specification, selected, module = specifications[role], prepared[role], self._modules[role]
            namespace = module.__dict__
            namespace.update(__name__=module.__name__, __file__=source_rows[role]["path"],
                             __package__="", __loader__=None, __spec__=None,
                             __builtins__=dict(builtins_map))
            namespace.update(capabilities(specification, source_rows["component"]["path"], sources["component"]))
            for local, binding in specification["bindings"].items():
                if type(binding) is str:
                    dependency, attribute = binding.split(".")
                    need(attribute in self._modules[dependency].__dict__, "already bound original dependency attribute")
                    namespace[local] = self._modules[dependency].__dict__[attribute]
                else:
                    dependency = self._modules[binding["module"]].__dict__
                    need(all(name in dependency for name in binding["only"]), "already bound restricted dependency facade")
                    namespace[local] = Facade({name: dependency[name] for name in binding["only"]})
            initial_names = set(namespace)
            # Execute only the unchanged selected declarations and bounded data
            # assignments. No old complete module or model function is executed.
            exec(selected["code"], namespace, namespace)
            need(set(namespace) == initial_names | set(selected["declared"]),
                 "definition execution introduced only selected declared names")
            details = verify_definitions(module, specification, selected)
            self._receipt["module_receipts"].append({
                **selected["receipt"], "private_module": module.__name__,
                "source": specification["source"], "bindings": specification["bindings"],
                "capabilities": specification["stdlib_capabilities"],
                "definition_structure": details,
            })
        for role, names in MODEL_EXPORTS.items():
            namespace = self._modules[role].__dict__
            need(all(name in namespace for name in names), "complete emitter role interface")
            if role in ("host", "raw", "model_api"):
                self._models[role] = Facade({name: namespace[name] for name in names})
            else:
                need(len(names) == 1 and type(namespace[names[0]]) is types.FunctionType,
                     "original callable emitter role")
                self._models[role] = namespace[names[0]]
        need(set(self._models) == set(MODEL_EXPORTS), "exact eight models")
        need(self._modules["host"].Model is self._modules["seek_model"].Model and
             self._modules["model_api"].Model.__bases__ == (self._modules["otrunc_model"].Model,),
             "distinct original host and dispatcher Model bindings")
        need(self._modules["qualify_frame_newfstatat"].ORACLE_SHA256 == source_rows["component"]["sha256"],
             "retained oracle hash equals the complete pinned source")
        self._receipt.update(
            private_module_count=22, selected_top_level_function_definitions=63,
            selected_class_definitions=9, selected_complete_assignment_groups=43,
            original_frozen_dataclass_definitions=1, original_imports_executed=0,
            declaration_data_evaluated=True, original_module_names_registered=False,
            eight_role_interfaces_bound=True,
        )
        self._verify_inputs("post_binding")
        self._receipt["status"] = "MODELS_BOUND_DATA_ONLY"

    def __enter__(self):
        need(self._state == "NEW", "a model binding context is entered once")
        self._state = "BINDING"
        self._receipt["lifecycle"] = self._state
        try:
            self._bind()
            self._state = "ACTIVE"
            self._receipt["lifecycle"] = self._state
            return self
        except BaseException as error:
            self._failure("binding", error)
            try:
                self._cleanup()
            except BaseException as cleanup_error:
                error.add_note("private model cleanup also failed: " + str(cleanup_error)[:2000])
            self._state = "CLOSED"
            self._receipt["lifecycle"] = self._state
            raise

    def _cleanup(self):
        removed, mismatches = [], []
        for name, module in reversed(tuple(self._registered.items())):
            if sys.modules.get(name) is module:
                del sys.modules[name]
                removed.append(name)
            else:
                mismatches.append(name)
        remaining = [name for name in self._registered if name in sys.modules]
        result = {"status": "PRIVATE_MODULES_REMOVED" if not mismatches and not remaining else "FAIL",
                  "owned_modules": len(self._registered), "removed": removed,
                  "identity_mismatches": mismatches, "remaining_names": remaining,
                  "unrelated_module_entries_modified": False}
        self._receipt["module_cleanup"] = result
        self._registered.clear()
        self._modules.clear()
        self._models.clear()
        self._snapshots.clear()
        need(not mismatches and not remaining, "private module custody changed; foreign entries were not removed")

    def close(self):
        if self._state == "CLOSED":
            return self.receipt
        error = None
        if self._state == "ACTIVE":
            try:
                self._verify_inputs("pre_cleanup")
                self._receipt["oracle"]["actual_disk_identity_rechecked_at_binding_exit"] = True
            except BaseException as caught:
                error = caught
        try:
            self._cleanup()
        except BaseException as caught:
            self._failure("cleanup", caught)
            if error is None:
                error = caught
            else:
                error.add_note("private model cleanup also failed: " + str(caught)[:2000])
        self._state = "CLOSED"
        self._receipt["lifecycle"] = self._state
        if error is not None:
            raise error
        return self.receipt

    def __exit__(self, error_type, error, traceback):
        if error is not None:
            self._failure("owner_context", error)
        try:
            self.close()
        except BaseException as close_error:
            if error is None:
                raise
            error.add_note("model binding close also failed: " + str(close_error)[:2000])
        return False


def bind_models(repo):
    """Create a one-use binding context; calling this factory reads no source."""
    return ModelBinding(repo)
