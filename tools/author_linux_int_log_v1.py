#!/usr/bin/env python3
# SPDX-License-Identifier: LGPL-2.1-or-later
"""Render the pinned Linux fixed-point logarithms with an explicit warning word."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

if sys.flags.optimize or not __debug__:
    raise SystemExit("Assertions are required")

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "src/linux_int_log_v1.hepta"
ABI = ROOT / "compatibility/native-linux-int-log-v1-abi.json"
LOCK = ROOT / "compatibility/native-linux-int-log-v1-linux-source-lock.json"
LOCKED = "tests/linux_reference/int_log_v1_locked"
EXPORTS = ("native_linux_intlog2_v1", "native_linux_intlog10_v1")
VARIANTS = ("correct", "zero-warning-dropped", "interpolation-dropped", "decimal-scale-wrong")
MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1
WARNING_WORD = 1 << 32
DECIMAL_SCALE = 646456993
LINUX_COMMIT = "7595a62d45ee1a2297eafa5f2ef5d0a45142d84d"
BASE_COMMIT = "36cf255956864e94c83a86ab95d6e43805e4794a"
PINS = (
    ("lib/math/int_log.c", 4741, "8f9da3a2ad3901572a3d48e3393065be4d4be612"),
    ("include/linux/int_log.h", 1295, "0a6f58c38b61ded3487c02c47dbcc5e08edcf780"),
    ("lib/math/tests/int_log_kunit.c", 2040, "14e854146cb44e880bba4b93d2f4a78c80a66833"),
)
IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
LOOKUP = "intlog_table_v1"
CORE = "intlog2_nonzero_v1"
WARNING = "intlog_zero_warning_v1"


def git_blob(raw):
    return hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()


def fixed_inputs():
    result = {}
    for path, size, expected_blob in PINS:
        raw = (ROOT / LOCKED / path).read_bytes()
        if len(raw) != size or git_blob(raw) != expected_blob:
            raise ValueError("Pinned original differs: " + path)
        result[path] = raw
    return result


def load_table():
    raw = fixed_inputs()["lib/math/int_log.c"]
    text = raw.decode("ascii")
    marker = "static const unsigned short logtable[256] = {\n"
    if text.count(marker) != 1:
        raise ValueError("Exactly one complete table declaration is required")
    body, separator, _ = text.split(marker, 1)[1].partition("\n};")
    if not separator:
        raise ValueError("The complete table terminator is required")
    pieces = [piece.strip() for piece in body.split(",")]
    if len(pieces) != 257 or pieces[-1] != "":
        raise ValueError("Exactly 256 comma-terminated table constants are required")
    if any(re.fullmatch(r"0x[0-9a-f]{4}", token) is None for token in pieces[:-1]):
        raise ValueError("A table token is not an exact nonempty u16 hex constant")
    table = tuple(int(token, 16) for token in pieces[:-1])
    if len(table) != 256 or any(not 0 <= value <= 65535 for value in table):
        raise ValueError("Invalid table width")
    return table


def packed_words(table):
    return tuple(sum(table[4 * index + lane] << (16 * lane) for lane in range(4))
                 for index in range(64))


class Function:
    """Strict typed construction; every block and value is registered explicitly."""

    def __init__(self, name, parameters):
        if IDENTIFIER.fullmatch(name) is None:
            raise ValueError("Invalid function name")
        self.name = name
        self.parameters = tuple(parameters)
        signature = ",".join(name + ":" + typ for name, typ in self.parameters)
        self.lines = [f"fn {name}({signature}) -> (u64) effects(trap) entry(start)"]
        self.definitions = set()
        self.blocks = {}
        self.local = {}
        self.edges = []
        self.calls = []
        self.current = None
        self.terminated = True
        self.instructions = 0
        self.finished = False

    def define(self, name, typ):
        if IDENTIFIER.fullmatch(name) is None or name in self.definitions:
            raise ValueError("Invalid or duplicate function-local value: " + name)
        if typ not in ("u64", "bool"):
            raise ValueError("Unsupported value type")
        self.definitions.add(name)
        self.local[name] = typ

    def block(self, name, parameters=()):
        if self.finished or not self.terminated:
            raise ValueError("Previous block has no terminator")
        if IDENTIFIER.fullmatch(name) is None or name in self.blocks:
            raise ValueError("Invalid or duplicate block: " + name)
        parameters = tuple(parameters)
        if name == "start" and parameters != self.parameters:
            raise ValueError("Entry parameters differ from the function signature")
        self.local = {}
        for parameter, typ in parameters:
            self.define(parameter, typ)
        self.blocks[name] = tuple(typ for _, typ in parameters)
        self.current = name
        self.terminated = False
        signature = ",".join(parameter + ":" + typ for parameter, typ in parameters)
        self.lines.append(f"block {name}({signature})")

    def require(self, arguments, typ="u64"):
        if self.current is None or self.terminated:
            raise ValueError("Instruction outside an open block")
        for argument in arguments:
            if self.local.get(argument) != typ:
                raise ValueError("Undefined or incorrectly typed block-local use: " + argument)

    def emit(self, name, typ, operation, arguments=(), attributes=None):
        arguments = tuple(arguments)
        self.require(arguments)
        arithmetic = {
            "bit.and", "int.add.wrap", "int.sub.wrap", "int.mul.wrap",
            "int.shl.checked", "int.shr.checked",
        }
        if operation == "const":
            if arguments or typ != "u64" or set(attributes or {}) != {"value"}:
                raise ValueError("Invalid constant")
            if type(attributes["value"]) is not int or not 0 <= attributes["value"] <= MASK64:
                raise ValueError("Constant outside u64")
        elif operation in arithmetic:
            if len(arguments) != 2 or typ != "u64" or attributes:
                raise ValueError("Invalid binary arithmetic")
        elif operation in ("compare.eq", "compare.gt", "compare.ge"):
            if len(arguments) != 2 or typ != "bool" or attributes:
                raise ValueError("Invalid comparison")
        elif operation == "call":
            if typ != "u64" or set(attributes or {}) != {"function"}:
                raise ValueError("Invalid internal call")
            self.calls.append((attributes["function"], len(arguments)))
        else:
            raise ValueError("Unsupported operation: " + operation)
        self.define(name, typ)
        line = f"  {name}:{typ} = {operation}({','.join(arguments)})"
        if attributes:
            line += " " + json.dumps(attributes, separators=(",", ":"), sort_keys=True)
        self.lines.append(line)
        self.instructions += 1
        return name

    def const(self, name, value):
        return self.emit(name, "u64", "const", attributes={"value": value})

    def edge(self, target, arguments):
        arguments = tuple(arguments)
        self.require(arguments)
        self.edges.append((target, tuple(self.local[arg] for arg in arguments)))
        return target + "(" + ",".join(arguments) + ")"

    def jump(self, target, *arguments):
        target_text = self.edge(target, arguments)
        self.lines.append("  jump " + target_text)
        self.terminated = True
        self.instructions += 1

    def branch(self, condition, yes, yes_args, no, no_args):
        self.require((condition,), "bool")
        yes_text = self.edge(yes, yes_args)
        no_text = self.edge(no, no_args)
        self.lines.append(f"  branch {condition} {yes_text} {no_text}")
        self.terminated = True
        self.instructions += 1

    def ret(self, value):
        self.require((value,))
        self.lines.append(f"  ret({value})")
        self.terminated = True
        self.instructions += 1

    def finish(self):
        if self.finished or not self.terminated or "start" not in self.blocks:
            raise ValueError("Incomplete or previously closed function")
        for target, types in self.edges:
            if self.blocks.get(target) != types:
                raise ValueError("Missing target or incorrect block arguments: " + target)
        self.lines.append("end")
        self.finished = True
        return self


def public_entry(name, decimal):
    fn = Function(name, (("raw_value", "u64"),))
    fn.block("start", fn.parameters)
    fn.const("input_mask", MASK32)
    fn.emit("selected_value", "u64", "bit.and", ("raw_value", "input_mask"))
    fn.const("input_zero", 0)
    fn.emit("is_zero", "bool", "compare.eq", ("selected_value", "input_zero"))
    fn.branch("is_zero", "warn", (), "nonzero", ("selected_value",))
    fn.block("warn")
    fn.emit("warning_result", "u64", "call", attributes={"function": WARNING})
    fn.ret("warning_result")
    fn.block("nonzero", (("positive_value", "u64"),))
    fn.emit("binary_log", "u64", "call", ("positive_value",), {"function": CORE})
    if decimal:
        fn.const("decimal_scale", DECIMAL_SCALE)
        fn.emit("decimal_product", "u64", "int.mul.wrap", ("binary_log", "decimal_scale"))
        fn.const("decimal_shift", 31)
        fn.emit("decimal_log", "u64", "int.shr.checked", ("decimal_product", "decimal_shift"))
        fn.ret("decimal_log")
    else:
        fn.ret("binary_log")
    return fn.finish()


def warning_entry():
    fn = Function(WARNING, ())
    fn.block("start")
    fn.const("zero_warning_word", WARNING_WORD)
    fn.ret("zero_warning_word")
    return fn.finish()


def logarithm_core():
    fn = Function(CORE, (("value", "u64"),))
    fn.block("start", fn.parameters)
    fn.const("initial_msb", 0)
    fn.jump("scan", "value", "value", "initial_msb")
    fn.block("scan", (("scan_value", "u64"), ("scan_remaining", "u64"), ("scan_msb", "u64")))
    fn.const("scan_one", 1)
    fn.emit("scan_more", "bool", "compare.gt", ("scan_remaining", "scan_one"))
    fn.branch("scan_more", "advance", ("scan_value", "scan_remaining", "scan_msb"),
              "compute", ("scan_value", "scan_msb"))
    fn.block("advance", (("advance_value", "u64"), ("advance_remaining", "u64"),
                         ("advance_msb", "u64")))
    fn.const("advance_one", 1)
    fn.emit("next_remaining", "u64", "int.shr.checked", ("advance_remaining", "advance_one"))
    fn.emit("next_msb", "u64", "int.add.wrap", ("advance_msb", "advance_one"))
    fn.jump("scan", "advance_value", "next_remaining", "next_msb")
    fn.block("compute", (("compute_value", "u64"), ("compute_msb", "u64")))
    fn.const("top_bit", 31)
    fn.emit("normalize_shift", "u64", "int.sub.wrap", ("top_bit", "compute_msb"))
    fn.emit("significand", "u64", "int.shl.checked", ("compute_value", "normalize_shift"))
    fn.const("index_shift", 23)
    fn.emit("wide_index", "u64", "int.shr.checked", ("significand", "index_shift"))
    fn.const("index_mask", 255)
    fn.emit("table_index", "u64", "bit.and", ("wide_index", "index_mask"))
    fn.emit("table_current", "u64", "call", ("table_index",), {"function": LOOKUP})
    fn.const("index_one", 1)
    fn.emit("next_wide_index", "u64", "int.add.wrap", ("table_index", "index_one"))
    fn.emit("next_table_index", "u64", "bit.and", ("next_wide_index", "index_mask"))
    fn.emit("table_next", "u64", "call", ("next_table_index",), {"function": LOOKUP})
    fn.const("table_mask", 65535)
    fn.emit("wrapped_difference", "u64", "int.sub.wrap", ("table_next", "table_current"))
    fn.emit("table_difference", "u64", "bit.and", ("wrapped_difference", "table_mask"))
    fn.const("tail_mask", 8388607)
    fn.emit("significand_tail", "u64", "bit.and", ("significand", "tail_mask"))
    fn.emit("interpolation_product", "u64", "int.mul.wrap",
            ("significand_tail", "table_difference"))
    fn.const("shift_fifteen", 15)
    fn.emit("interpolation", "u64", "int.shr.checked", ("interpolation_product", "shift_fifteen"))
    fn.const("integer_shift", 24)
    fn.emit("integer_part", "u64", "int.shl.checked", ("compute_msb", "integer_shift"))
    fn.const("fraction_shift", 8)
    fn.emit("fraction_part", "u64", "int.shl.checked", ("table_current", "fraction_shift"))
    fn.emit("coarse_result", "u64", "int.add.wrap", ("integer_part", "fraction_part"))
    fn.emit("precise_result", "u64", "int.add.wrap", ("coarse_result", "interpolation"))
    fn.ret("precise_result")
    return fn.finish()


def table_lookup(table):
    words = packed_words(table)
    fn = Function(LOOKUP, (("index", "u64"),))
    fn.block("start", fn.parameters)
    fn.const("lookup_mask", 255)
    fn.emit("lookup_index", "u64", "bit.and", ("index", "lookup_mask"))
    fn.const("word_shift", 2)
    fn.emit("word_index", "u64", "int.shr.checked", ("lookup_index", "word_shift"))
    fn.const("lane_mask", 3)
    fn.emit("lane_index", "u64", "bit.and", ("lookup_index", "lane_mask"))
    fn.const("lane_width", 16)
    fn.emit("lane_shift", "u64", "int.mul.wrap", ("lane_index", "lane_width"))
    fn.jump("select_0_64", "word_index", "lane_shift")

    def node(low, high):
        label = f"select_{low}_{high}"
        stem = f"select_{low}_{high}"
        index_name, shift_name = stem + "_index", stem + "_shift"
        fn.block(label, ((index_name, "u64"), (shift_name, "u64")))
        if high - low == 1:
            packed = fn.const(f"packed_word_{low}", words[low])
            fn.jump("unpack", packed, shift_name)
            return
        middle = (low + high) // 2
        mid = fn.const(stem + "_middle", middle)
        upper = fn.emit(stem + "_upper", "bool", "compare.ge", (index_name, mid))
        fn.branch(upper, f"select_{middle}_{high}", (index_name, shift_name),
                  f"select_{low}_{middle}", (index_name, shift_name))
        node(low, middle)
        node(middle, high)

    node(0, 64)
    fn.block("unpack", (("unpack_word", "u64"), ("unpack_shift", "u64")))
    fn.const("unpack_mask", 65535)
    fn.emit("shifted_word", "u64", "int.shr.checked", ("unpack_word", "unpack_shift"))
    fn.emit("table_value", "u64", "bit.and", ("shifted_word", "unpack_mask"))
    fn.ret("table_value")
    return fn.finish()


def build_correct(table):
    functions = [
        public_entry(EXPORTS[0], False),
        public_entry(EXPORTS[1], True),
        warning_entry(),
        logarithm_core(),
        table_lookup(table),
    ]
    signatures = {}
    for fn in functions:
        if fn.name in signatures or not fn.finished:
            raise ValueError("Duplicate or incomplete function")
        signatures[fn.name] = len(fn.parameters)
    for fn in functions:
        for target, count in fn.calls:
            if signatures.get(target) != count:
                raise ValueError("Missing callee or incorrect call arity")
    if any(name not in signatures for name in EXPORTS):
        raise ValueError("Undefined export")
    lines = [
        "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf",
        "exports(" + ",".join(EXPORTS) + ")",
    ]
    for fn in functions:
        lines.extend(fn.lines)
    return ("\n".join(lines) + "\n").encode("ascii"), functions


MUTATIONS = {
    "zero-warning-dropped": (
        '  zero_warning_word:u64 = const() {"value":4294967296}',
        '  zero_warning_word:u64 = const() {"value":0}',
    ),
    "interpolation-dropped": (
        "  interpolation:u64 = int.shr.checked(interpolation_product,shift_fifteen)",
        '  interpolation:u64 = const() {"value":0}',
    ),
    "decimal-scale-wrong": (
        '  decimal_scale:u64 = const() {"value":646456993}',
        '  decimal_scale:u64 = const() {"value":646456992}',
    ),
}


def generate(variant="correct"):
    if variant not in VARIANTS:
        raise ValueError("Unknown implementation variant")
    raw, _ = build_correct(load_table())
    if variant == "correct":
        return raw
    before, after = (value.encode("ascii") for value in MUTATIONS[variant])
    if raw.count(before) != 1:
        raise ValueError("Mutation no longer has one exact instruction site")
    changed = raw.replace(before, after)
    differences = sum(left != right for left, right in zip(raw.splitlines(), changed.splitlines()))
    if len(raw.splitlines()) != len(changed.splitlines()) or differences != 1:
        raise ValueError("A qualification variant must change exactly one line")
    return changed


def source_lock():
    originals = fixed_inputs()
    files = []
    for path, size, blob in PINS:
        files.append({
            "upstream_path": path,
            "local_path": LOCKED + "/" + path,
            "bytes": size,
            "sha256": hashlib.sha256(originals[path]).hexdigest(),
            "git_blob": blob,
            "url": f"https://github.com/gregkh/linux/blob/{LINUX_COMMIT}/{path}",
        })
    return {
        "schema": "heptakernel.linux-int-log-source-lock.v1",
        "repository": "gregkh/linux",
        "commit": LINUX_COMMIT,
        "version": "7.3.4",
        "tag": "v7.3.4",
        "reference_originals": ["lib/math/int_log.c"],
        "compiled_originals": [],
        "files": files,
        "original_source_modifications": [],
        "stage": "source_only",
        "host_wrapper": None,
        "host_shims": [],
        "host_environment_required": {"CHAR_BIT": 8, "unsigned_int_bits": 32, "u32_bits": 32,
                                      "unsigned_short_bits": 16, "u64_bits": 64},
        "future_wrapper_contract": "Execute the unchanged original, count actual reaches of WARN_ON(1), and return (warning_count << 32) | numeric_result after converting the raw u64 argument to u32.",
        "compiler_calls": 0,
        "native_calls": 0,
        "guest_calls": 0,
        "kernel_warning_output_integrated": False,
    }


def contract(raw):
    _, functions = build_correct(load_table())
    return {
        "schema": "heptakernel.native-linux-int-log-abi.v1",
        "source": "src/linux_int_log_v1.hepta",
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "profile": "hepta.hia.program.disjoint.v1",
        "exports": {name: {"parameters": [1], "effects": 8} for name in EXPORTS},
        "arguments": ["raw_value:u64"],
        "register_words": 1,
        "input_mask": MASK32,
        "result": "(WARN_ON(1) reach count << 32) | original unsigned numeric result",
        "result_fields": {"low_bits": [0, 31], "high_bits": [32, 63], "warning_count_range": [0, 1]},
        "zero_selected_value_result": WARNING_WORD,
        "positive_result_maxima": {EXPORTS[0]: 536870911, EXPORTS[1]: 161614247},
        "numeric_scale": 1 << 24,
        "decimal_scale_numerator": DECIMAL_SCALE,
        "decimal_scale_shift": 31,
        "table": {"entries": 256, "entry_bits": 16, "packed_constants": 64,
                  "lanes_per_word": 4, "lane_shifts": [0, 16, 32, 48],
                  "selection_comparisons_per_call": 6, "lookups_per_positive_call": 2},
        "normalization_shift_range": [0, 31],
        "scan_iterations_maximum": 31,
        "source_counts": {"functions": len(functions),
                          "blocks": sum(len(fn.blocks) for fn in functions),
                          "instructions": sum(fn.instructions for fn in functions)},
        "executed_instruction_bounds_including_calls_and_terminators":
            {EXPORTS[0]: 322, EXPORTS[1]: 326},
        "executed_block_bound_including_callees": 85,
        "maximum_call_depth": 3,
        "external_imports": 0,
        "buffer_arguments": 0,
        "memory_effects": [],
        "qualification_variants": list(VARIANTS[1:]),
        "reference": {"repository": "gregkh/linux", "commit": LINUX_COMMIT,
                      "paths": [path for path, _, _ in PINS],
                      "lock": str(LOCK.relative_to(ROOT))},
        "scope": "Versioned ordinary scalar ABI preserving exact fixed-source numeric values and explicit warning requests. Encoded requests do not emit kernel WARN diagnostics, perform kernel caller integration, or establish complete kernel-effect equivalence.",
        "qualification_stage": "source_only",
        "compiler_calls": 0,
        "native_calls": 0,
        "guest_calls": 0,
        "kernel_warning_output_integrated": False,
        "default_runtime_adopted": False,
        "full_linux_acceptance": "HOLD",
    }


def model(raw_value, export, variant="correct"):
    """Static integer calculation for evidence; this never executes HIA or C."""
    if not 0 <= raw_value <= MASK64 or export not in EXPORTS or variant not in VARIANTS:
        raise ValueError("Invalid static-model argument")
    value = raw_value & MASK32
    if value == 0:
        return 0 if variant == "zero-warning-dropped" else WARNING_WORD
    table = load_table()
    msb = value.bit_length() - 1
    significand = value * (1 << (31 - msb))
    index, remainder = divmod(significand - (1 << 31), 1 << 23)
    following = table[index + 1] if index < 255 else 65536
    interpolation = (remainder * (following - table[index])) // (1 << 15)
    if variant == "interpolation-dropped":
        interpolation = 0
    binary = msb * (1 << 24) + table[index] * 256 + interpolation
    if export == EXPORTS[0]:
        return binary
    scale = DECIMAL_SCALE - (variant == "decimal-scale-wrong")
    return (binary * scale) // (1 << 31)


def selfcheck(raw):
    table = load_table()
    source_bytes = b"".join(value.to_bytes(2, "little") for value in table)
    words = {}
    pattern = re.compile(r"  packed_word_([0-9]+):u64 = const\(\) (\{.*\})")
    for line in raw.decode("ascii").splitlines():
        match = pattern.fullmatch(line)
        if match:
            index = int(match.group(1))
            if index in words:
                raise ValueError("Duplicate generated packed-word index")
            words[index] = json.loads(match.group(2))["value"]
    if set(words) != set(range(64)):
        raise ValueError("The complete set of 64 generated packed constants is required")
    generated_bytes = b"".join(words[index].to_bytes(8, "little") for index in range(64))
    if generated_bytes != source_bytes:
        raise ValueError("Generated packed table is not byte-identical to all 256 source entries")
    for index in range(256):
        if ((words[index // 4] >> (16 * (index % 4))) & 65535) != table[index]:
            raise ValueError("Generated table extraction differs")

    # These are fixed-source test expectations, evaluated only by the static integer model.
    expected2 = ((0, 0), (1, 0), (2, 16777216), (3, 26591232), (4, 33554432),
                 (8, 50331648), (16, 67108864), (32, 83886080), (MASK32, 536870911))
    expected10 = ((0, 0), (1, 0), (6, 13055203), (10, 16777225), (100, 33554450),
                  (1000, 50331675), (10000, 67108862), (MASK32, 161614247))
    for export, expectations in zip(EXPORTS, (expected2, expected10)):
        for value, expected in expectations:
            observed = model(value, export)
            if (observed & MASK32) != expected or (observed >> 32) != (value == 0):
                raise ValueError("Static calculation disagrees with a fixed-source KUnit value")

    witness_specs = (
        ("zero-warning-dropped", EXPORTS[0], 0, WARNING_WORD, 0),
        ("interpolation-dropped", EXPORTS[0], 513, 151042176, 150994944),
        ("decimal-scale-wrong", EXPORTS[1], 5, 11726780, 11726779),
    )
    witnesses = []
    for variant, export, argument, expected, wrong in witness_specs:
        if model(argument, export) != expected or model(argument, export, variant) != wrong:
            raise ValueError("Incorrect-control witness calculation differs")
        witnesses.append({"variant": variant, "export": export, "raw_value": argument,
                          "correct": expected, "wrong": wrong, "changed_instruction_lines": 1})

    hashes = {variant: hashlib.sha256(generate(variant)).hexdigest() for variant in VARIANTS}
    if len(set(hashes.values())) != len(VARIANTS):
        raise ValueError("Qualification variants have duplicate source bytes")
    deltas = [((table[(index + 1) % 256] - table[index]) & 65535) for index in range(256)]
    _, functions = build_correct(table)
    return {
        "pinned_files_verified": len(PINS),
        "table_entries_verified": 256,
        "table_packed_words_verified": 64,
        "table_bytes_verified": len(source_bytes),
        "table_u16le_sha256": hashlib.sha256(source_bytes).hexdigest(),
        "source_and_generated_table_bytes_identical": True,
        "table_delta_range": [min(deltas), max(deltas)],
        "last_wrapped_table_delta": deltas[-1],
        "static_kunit_value_calculations": len(expected2) + len(expected10),
        "checks_execute_hia_or_original_c": False,
        "variant_sha256": hashes,
        "witnesses": witnesses,
        "functions": [{"name": fn.name, "blocks": len(fn.blocks),
                       "ssa_definitions": len(fn.definitions), "instructions": fn.instructions,
                       "local_definitions_unique": True, "block_edges_typechecked": len(fn.edges),
                       "internal_calls_typechecked": len(fn.calls)} for fn in functions],
    }


def canonical_json(value):
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode("utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    if args.write == args.check:
        raise ValueError("Choose exactly one of --write and --check")
    if args.report.exists():
        raise ValueError("A fresh report path is required")
    raw = generate()
    evidence = selfcheck(raw)
    abi = canonical_json(contract(raw))
    lock = canonical_json(source_lock())
    outputs = ((SOURCE, raw), (ABI, abi), (LOCK, lock))
    if args.write:
        if any(path.exists() for path, _ in outputs):
            raise ValueError("All generated destinations must be absent before --write")
        for path, data in outputs:
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as stream:
                stream.write(data)
    if any(path.read_bytes() != data for path, data in outputs):
        raise ValueError("Source, canonical ABI or lock differs from the fixed author")
    result = {
        "schema": "heptakernel.linux-int-log-author.v1",
        "status": "PASS",
        "base_commit": BASE_COMMIT,
        "source_bytes": len(raw),
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "source_git_blob": git_blob(raw),
        "abi_bytes": len(abi),
        "abi_sha256": hashlib.sha256(abi).hexdigest(),
        "lock_sha256": hashlib.sha256(lock).hexdigest(),
        "author_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "exports": list(EXPORTS),
        "static_checks": evidence,
        "compiler_calls": 0,
        "native_calls": 0,
        "guest_calls": 0,
        "kernel_warning_output_integrated": False,
        "full_linux_acceptance": "HOLD",
    }
    args.report.parent.mkdir(parents=True, exist_ok=True)
    with args.report.open("xb") as stream:
        stream.write(canonical_json(result))
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
