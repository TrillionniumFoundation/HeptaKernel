#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact unsigned source equivalence through reduced ordered decision diagrams.
The retained pure HIA fragment is interpreted symbolically as data. No compiler,
native HIA object, old project method or guest is run. Runtime and machine-code
semantics are outside this source proof.
"""
from __future__ import annotations
import argparse
import functools
import hashlib
import json
import os
from pathlib import Path
import re
import resource
import shutil
import sys
import time

PINS = {
    "legacy": (7333, "dae27cb79ca62f708e46b1c9e2cfdb8fce21c76bdeb564cb8a94428db6d65c7e",
               "e84c5d490e0d556a386af425a5f10414087d9bba"),
    "selector": (2291, "ab8d6e6a14d5d9abc9da4bc63bc5e6ab74dd25f590641f76d3e17802fec168fa",
                 "e200252d4345a9b75dc7d59ced5f9e73ef3c3a9c"),
    "provider": (2118, "f4dfc6a84885d6e0862f3ac44f03eb75f28966d808ddf7448fc60c579aa5f44e",
                 "e14280f013433cae97b001e80c2accbfbb2a4f32"),
}
WIDTH = {"bool": 1, "u32": 32, "u64": 64}
IDENT = r"[A-Za-z_][A-Za-z_0-9]*"
MAX_NODES = 1500000
MAX_ITE_CACHE = 4000000
MAX_BLOCK_STATES = 600000

def require(ok, message):
    if not ok:
        raise ValueError(message)

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()}

class BDD:
    """0/1 terminals; a node chooses its high child when its input bit is 1."""
    def __init__(self):
        self.nodes = [(1 << 30, 0, 0), (1 << 30, 1, 1)]
        self.unique = {}
        self.cache = {}

    def node(self, var, low, high):
        if low == high:
            return low
        require(0 <= var < min(self.nodes[low][0], self.nodes[high][0]), "BDD variable order")
        key = (var, low, high)
        found = self.unique.get(key)
        if found is not None:
            return found
        require(len(self.nodes) < MAX_NODES, "BDD node budget")
        result = len(self.nodes)
        self.nodes.append(key)
        self.unique[key] = result
        return result

    def var(self, index):
        return self.node(index, 0, 1)

    def ite(self, cond, yes, no):
        if cond == 1 or yes == no:
            return yes
        if cond == 0:
            return no
        if yes == 1 and no == 0:
            return cond
        key = (cond, yes, no)
        known = self.cache.get(key)
        if known is not None:
            return known
        var = min(self.nodes[cond][0], self.nodes[yes][0], self.nodes[no][0])
        def cofactor(n, high):
            item = self.nodes[n]
            return item[2 if high else 1] if item[0] == var else n
        low = self.ite(cofactor(cond, False), cofactor(yes, False), cofactor(no, False))
        high = self.ite(cofactor(cond, True), cofactor(yes, True), cofactor(no, True))
        result = self.node(var, low, high)
        require(len(self.cache) < MAX_ITE_CACHE, "BDD apply budget")
        self.cache[key] = result
        return result

    def inv(self, a):
        return self.ite(a, 0, 1)

    def both(self, a, b):
        return self.ite(a, b, 0)

    def either(self, a, b):
        return self.ite(a, 1, b)

    def xor(self, a, b):
        return self.ite(a, self.inv(b), b)

    def evaluate(self, node, assignment):
        while node > 1:
            var, low, high = self.nodes[node]
            node = high if assignment.get(var, 0) else low
        return node

    def witness(self, node):
        require(node != 0, "no satisfying assignment")
        result = {}
        while node > 1:
            var, low, high = self.nodes[node]
            if low:
                result[var] = 0
                node = low
            else:
                result[var] = 1
                node = high
        return result

    def invariant(self):
        require(len(self.unique) == len(self.nodes)-2, "BDD unique table extent")
        for index, (var, low, high) in enumerate(self.nodes[2:], 2):
            require(low != high and 0 <= low < index and 0 <= high < index, "BDD child/reduction")
            require(var < min(self.nodes[low][0], self.nodes[high][0]), "BDD final order")
            require(self.unique[(var, low, high)] == index, "BDD unique table identity")
        return {"nodes": len(self.nodes), "ite_cache": len(self.cache),
                "ordered_reduced_unique": True}

@functools.lru_cache(maxsize=4096)
def constant(kind, number):
    require(kind in WIDTH and type(number) is int, "constant type")
    width = WIDTH[kind]
    require(0 <= number < (1 << width), "constant extent")
    return kind, tuple((number >> bit) & 1 for bit in range(width))

def concrete(value):
    return (sum(node << i for i, node in enumerate(value[1]))
            if all(node in (0, 1) for node in value[1]) else None)

def variable(manager, kind, indices):
    require(len(indices) == WIDTH[kind], "variable width")
    return kind, tuple(manager.var(i) for i in indices)

def bv_select(manager, cond, yes, no):
    require(yes[0] == no[0], "select type")
    return yes[0], tuple(manager.ite(cond, a, b) for a, b in zip(yes[1], no[1]))

def bv_equal(manager, left, right):
    require(left[0] == right[0], "comparison type")
    result = 1
    for a, b in zip(left[1], right[1]):
        result = manager.both(result, manager.inv(manager.xor(a, b)))
    return result

def bv_less(manager, left, right):
    require(left[0] == right[0] and left[0] != "bool", "unsigned comparison type")
    less, equal = 0, 1
    for a, b in zip(reversed(left[1]), reversed(right[1])):
        less = manager.either(less, manager.both(equal, manager.both(manager.inv(a), b)))
        equal = manager.both(equal, manager.inv(manager.xor(a, b)))
    return less

def bv_add(manager, left, right, subtract=False):
    require(left[0] == right[0] and left[0] != "bool", "integer arithmetic type")
    width = WIDTH[left[0]]
    a, b = concrete(left), concrete(right)
    if a is not None and b is not None:
        return constant(left[0], (a-b if subtract else a+b) % (1 << width))
    carry = int(subtract)
    result = []
    for a, b in zip(left[1], right[1]):
        if subtract:
            b = manager.inv(b)
        different = manager.xor(a, b)
        result.append(manager.xor(different, carry))
        carry = manager.either(manager.both(a, b), manager.both(different, carry))
    return left[0], tuple(result)

def value_at(manager, value, assignment):
    return sum(manager.evaluate(node, assignment) << i for i, node in enumerate(value[1]))

def split_names(raw):
    if not raw:
        return []
    names = raw.split(",")
    require(all(re.fullmatch(IDENT, name) for name in names), "operand list")
    return names

def typed_names(raw):
    if not raw:
        return []
    result = []
    for part in raw.split(","):
        match = re.fullmatch(r"("+IDENT+r"):(bool|u32|u64)", part)
        require(match is not None, "typed operand")
        result.append((match[1], match[2]))
    require(len({n for n, _ in result}) == len(result), "duplicate parameters")
    return result

def selected_function(raw, name):
    require(type(raw) is bytes and raw.endswith(b"\n") and b"\r" not in raw, "source format")
    lines = raw.decode("ascii").splitlines(keepends=True)
    starts = [i for i, line in enumerate(lines) if line.startswith("fn "+name+"(")]
    require(len(starts) == 1, "selected declaration")
    start = starts[0]
    ends = [i for i in range(start+1, len(lines)) if lines[i] == "end\n"]
    require(ends, "selected function end")
    require(not any(line.startswith("fn ") for line in lines[start+1:ends[0]]), "nested function")
    return "".join(lines[start:ends[0]+1]).encode("ascii")

def parse_function(raw):
    lines = raw.decode("ascii").splitlines()
    header = re.fullmatch(r"fn ("+IDENT+r")\((.*)\) -> \((u32|u64)\) effects\(trap\) entry\(("+IDENT+r")\)", lines[0])
    require(header is not None and lines[-1] == "end", "pure function signature")
    function = {"name": header[1], "params": typed_names(header[2]),
                "result": header[3], "entry": header[4], "blocks": {}, "raw": raw}
    block = None
    for line in lines[1:-1]:
        if line.startswith("block "):
            match = re.fullmatch(r"block ("+IDENT+r")\((.*)\)", line)
            require(match is not None and match[1] not in function["blocks"], "block declaration")
            require(block is None or "term" in block, "missing block terminator")
            block = {"params": typed_names(match[2]), "ops": []}
            function["blocks"][match[1]] = block
            continue
        require(block is not None and line.startswith("  ") and "term" not in block, "block instruction")
        text = line[2:]
        match = re.fullmatch(r"("+IDENT+r"):(bool|u32|u64) = ([a-z.]+)\(([^)]*)\)(?: (\{.*\}))?", text)
        if match:
            attrs = json.loads(match[5]) if match[5] else {}
            require(type(attrs) is dict, "operation attributes")
            block["ops"].append((match[1], match[2], match[3], split_names(match[4]), attrs))
            continue
        match = re.fullmatch(r"branch ("+IDENT+r") ("+IDENT+r")\(([^)]*)\) ("+IDENT+r")\(([^)]*)\)", text)
        if match:
            block["term"] = ("branch", match[1], match[2], split_names(match[3]), match[4], split_names(match[5]))
            continue
        match = re.fullmatch(r"jump ("+IDENT+r")\(([^)]*)\)", text)
        if match:
            block["term"] = ("jump", match[1], split_names(match[2]))
            continue
        match = re.fullmatch(r"ret\(("+IDENT+r")\)", text)
        require(match is not None, "unsupported pure instruction")
        block["term"] = ("ret", match[1])
    require(block is not None and "term" in block, "last block terminator")
    require(function["entry"] in function["blocks"], "entry block")
    require(function["params"] == function["blocks"][function["entry"]]["params"], "entry arguments")
    for body in function["blocks"].values():
        names = dict(body["params"])
        for name, kind, op, args, attrs in body["ops"]:
            require(name not in names and all(a in names for a in args), "SSA definition/use")
            names[name] = kind
            require(op in {"const", "compare.eq", "compare.ne", "compare.lt", "compare.le",
                           "bool.and", "bit.and", "int.add.wrap", "int.sub.wrap",
                           "int.shl.checked", "int.shr.checked", "int.cast", "call"}, "operation whitelist")
        term = body["term"]
        destinations = []
        if term[0] == "ret":
            require(names.get(term[1]) == function["result"], "return type")
        elif term[0] == "jump":
            destinations.append((term[1], term[2]))
        else:
            require(names.get(term[1]) == "bool", "branch type")
            destinations.extend(((term[2], term[3]), (term[4], term[5])))
        for destination, args in destinations:
            require(destination in function["blocks"], "branch target")
            params = function["blocks"][destination]["params"]
            require(len(args) == len(params) and all(names.get(a) == kind for a, (_, kind) in zip(args, params)), "branch argument types")
    return function

class CheckedShift(Exception):
    pass

class Symbolic:
    def __init__(self, manager, functions):
        self.bdd = manager
        self.functions = {f["name"]: f for f in functions}
        require(len(self.functions) == len(functions), "duplicate functions")
        self.memo = {}
        self.active = set()
        self.max_active = 0

    def operation(self, kind, op, args, attrs):
        m = self.bdd
        if op == "const":
            require(not args and set(attrs) == {"value"}, "const attributes")
            return constant(kind, attrs["value"]), 0
        if op == "call":
            require(set(attrs) == {"function"} and attrs["function"] in self.functions, "call target")
            function = self.functions[attrs["function"]]
            require(kind == function["result"], "call result")
            return self.call(function["name"], tuple(args))
        if op == "int.cast":
            require(len(args) == 1 and attrs == {"mode": "wrap"} and kind != "bool" and args[0][0] != "bool", "integer wrap cast")
            bits = args[0][1]
            return (kind, (bits+(0,)*WIDTH[kind])[:WIDTH[kind]]), 0
        require(attrs == {} and len(args) == 2, "binary operation attributes/arity")
        a, b = args
        if op.startswith("compare."):
            require(kind == "bool" and a[0] == b[0], "comparison types")
            if op in ("compare.eq", "compare.ne"):
                x = bv_equal(m, a, b)
                return ("bool", (m.inv(x) if op == "compare.ne" else x,)), 0
            x = bv_less(m, a, b)
            if op == "compare.le":
                x = m.either(x, bv_equal(m, a, b))
            return ("bool", (x,)), 0
        require(kind == a[0] == b[0], "binary result type")
        if op in ("bit.and", "bool.and"):
            require((kind == "bool") == (op == "bool.and"), "and type")
            return (kind, tuple(m.both(x, y) for x, y in zip(a[1], b[1]))), 0
        if op in ("int.add.wrap", "int.sub.wrap"):
            return bv_add(m, a, b, op == "int.sub.wrap"), 0
        require(op in ("int.shl.checked", "int.shr.checked") and kind != "bool", "checked shift op")
        shift = concrete(b)
        require(shift is not None, "shift count outside the proof fragment")
        if shift >= WIDTH[kind]:
            raise CheckedShift()
        if op == "int.shl.checked":
            bits = ((0,)*shift+a[1])[:WIDTH[kind]]
        else:
            bits = a[1][shift:]+(0,)*shift
        return (kind, bits), 0

    def prefix(self, function, block_name, args):
        block = function["blocks"][block_name]
        require(len(args) == len(block["params"]), "block arity")
        env = {}
        for value, (name, kind) in zip(args, block["params"]):
            require(value[0] == kind, "block actual type")
            env[name] = value
        trapped = 0
        for name, kind, op, operands, attrs in block["ops"]:
            try:
                value, bad = self.operation(kind, op, [env[n] for n in operands], attrs)
            except CheckedShift:
                return env, 1, None
            env[name] = value
            trapped = self.bdd.either(trapped, bad)
        return env, trapped, block["term"]

    def block(self, function_name, block_name, args):
        key = (function_name, block_name, args)
        if key in self.memo:
            return self.memo[key]
        require(key not in self.active and len(self.active) < 1024, "nonterminating or excessive symbolic path")
        require(len(self.memo) < MAX_BLOCK_STATES, "symbolic state budget")
        self.active.add(key)
        self.max_active = max(self.max_active, len(self.active))
        function = self.functions[function_name]
        env, trapped, term = self.prefix(function, block_name, args)
        if term is None:
            result = constant(function["result"], 0), 1
        elif term[0] == "ret":
            result = env[term[1]], trapped
        elif term[0] == "jump":
            value, bad = self.block(function_name, term[1], tuple(env[n] for n in term[2]))
            result = value, self.bdd.either(trapped, bad)
        else:
            cond = env[term[1]][1][0]
            if cond in (0, 1):
                destination, names = (term[2], term[3]) if cond else (term[4], term[5])
                value, bad = self.block(function_name, destination, tuple(env[n] for n in names))
            else:
                yes, yesbad = self.block(function_name, term[2], tuple(env[n] for n in term[3]))
                no, nobad = self.block(function_name, term[4], tuple(env[n] for n in term[5]))
                value = bv_select(self.bdd, cond, yes, no)
                bad = self.bdd.ite(cond, yesbad, nobad)
            result = value, self.bdd.either(trapped, bad)
        self.active.remove(key)
        self.memo[key] = result
        return result

    def call(self, name, args):
        function = self.functions[name]
        return self.block(name, function["entry"], args)

def priority_spec(manager, mask, count, cursor):
    """Independent cyclic priority over input bits, with the public sentinels."""
    answer = constant("u64", 64)
    order = list(range(cursor+1, count))+list(range(cursor+1))
    for bit in reversed(order):
        answer = bv_select(manager, mask[1][bit], constant("u64", bit), answer)
    invalid = 0
    for node in mask[1][count:]:
        invalid = manager.either(invalid, node)
    return bv_select(manager, invalid, constant("u64", 65), answer)

def boolean_controls():
    m = BDD()
    a = variable(m, "u32", [2*i for i in range(32)])
    b = variable(m, "u32", [2*i+1 for i in range(32)])
    # Only the low three bits vary in this concrete cross-check.
    a = ("u32", a[1][:3]+(0,)*29)
    b = ("u32", b[1][:3]+(0,)*29)
    add, sub = bv_add(m, a, b), bv_add(m, a, b, True)
    lt, eq = bv_less(m, a, b), bv_equal(m, a, b)
    checks = 0
    for x in range(8):
        for y in range(8):
            assignment = {2*i: (x >> i) & 1 for i in range(3)}
            assignment.update({2*i+1: (y >> i) & 1 for i in range(3)})
            require(value_at(m, add, assignment) == (x+y) % (1 << 32), "addition control")
            require(value_at(m, sub, assignment) == (x-y) % (1 << 32), "subtraction control")
            require(m.evaluate(lt, assignment) == int(x < y), "unsigned comparison control")
            require(m.evaluate(eq, assignment) == int(x == y), "equality control")
            checks += 4
    return {"concrete_checks": checks, **m.invariant()}

def guard_proof(legacy, selector, provider):
    m = BDD()
    engine = Symbolic(m, [legacy, selector, provider])
    count = variable(m, "u64", [2*i for i in range(64)])
    cursor = variable(m, "u64", [2*i+1 for i in range(64)])
    mask = variable(m, "u64", list(range(128, 192)))
    expected = m.both(bv_less(m, constant("u64", 0), count),
                     m.both(m.inv(bv_less(m, constant("u64", 64), count)),
                            bv_less(m, cursor, count)))
    rows = []
    for function in (legacy, selector):
        env, bad, term = engine.prefix(function, function["entry"], (mask, count, cursor))
        require(bad == 0 and term[0] == "branch" and not term[5], "entry guard shape")
        guard = env[term[1]][1][0]
        require(guard == expected, "complete unsigned entry guard relation")
        value, trapped = engine.block(function["name"], term[4], ())
        require(trapped == 0 and concrete(value) == 65, "invalid guard branch result")
        rows.append({"function": function["name"], "guard_equals_0_lt_count_le_64_and_cursor_lt_count": True,
                     "all_invalid_count_cursor_inputs_return_65_without_trap": True})
    return {"unsigned_count_bits": 64, "unsigned_cursor_bits": 64,
            "ready_mask_bits": 64, "functions": rows, **m.invariant()}

def negative_controls(legacy, selector, provider):
    variants = [
        ("wrong_idle_sentinel", legacy, b'idlecode:u64 = const() {"value":64}',
         b'idlecode:u64 = const() {"value":63}', 1, 0),
        ("ignores_cursor_suffix", selector, b'suffix:u64 = bit.and(tmask,upper_mask)',
         b'suffix:u64 = bit.and(tmask,tmask)', 2, 0),
        ("last_cursor_takes_invalid_shift", selector,
         b'branch at_last choose(amask) tail(amask,acursor)',
         b'branch at_last tail(amask,acursor) tail(amask,acursor)', 64, 63),
        ("fls_count_increments_twice", provider, b'count_one:u32 = const() {"value":1}',
         b'count_one:u32 = const() {"value":2}', 1, 0),
    ]
    rows = []
    for label, original, before, after, count, cursor in variants:
        require(original["raw"].count(before) == 1, "negative control edit")
        mutant = parse_function(original["raw"].replace(before, after))
        funcs = [mutant if f["name"] == original["name"] else f for f in (legacy, selector, provider)]
        m = BDD()
        engine = Symbolic(m, funcs)
        mask = variable(m, "u64", list(range(64)))
        entry = legacy["name"] if original["name"] == legacy["name"] else selector["name"]
        value, trapped = engine.call(entry, (mask, constant("u64", count), constant("u64", cursor)))
        expected = priority_spec(m, mask, count, cursor)
        different = m.either(trapped, m.inv(bv_equal(m, value, expected)))
        require(different != 0, "negative control not detected")
        witness = m.witness(different)
        concrete_mask = sum(witness.get(i, 0) << i for i in range(64))
        rows.append({"label": label, "count": count, "cursor": cursor, "ready": concrete_mask,
                     "symbolic_difference_nonzero": True, "trap": bool(m.evaluate(trapped, witness)),
                     "actual_symbolic_result_at_witness": value_at(m, value, witness),
                     "expected_result_at_witness": value_at(m, expected, witness),
                     "mutant_function": identity(mutant["raw"]), **m.invariant()})
    return rows

def prove(raws):
    legacy = parse_function(selected_function(raws["legacy"], "f1"))
    selector = parse_function(selected_function(raws["selector"], "native_x86_ready_choose_bit_scan"))
    provider = parse_function(selected_function(raws["provider"], "native_linux_fls64"))
    controls = boolean_controls()
    guard = guard_proof(legacy, selector, provider)
    fm = BDD()
    fe = Symbolic(fm, [legacy, selector, provider])
    full_mask = variable(fm, "u64", list(range(64)))
    fls, flsbad = fe.call(provider["name"], (full_mask,))
    expected_fls = constant("u32", 0)
    for index, bit in enumerate(full_mask[1]):
        expected_fls = bv_select(fm, bit, constant("u32", index+1), expected_fls)
    require(flsbad == 0 and fls == expected_fls, "complete fls64 source relation")
    fls_proof = {**fm.invariant(), "symbolic_block_states": len(fe.memo)}
    del fe, fm, full_mask, fls, expected_fls
    rows, partitions = [], []
    for count in range(1, 65):
        # Each exact count is a disjoint input domain and owns its BDD namespace.
        # Release that namespace after all of its cursor cases and invariants.
        m = BDD()
        engine = Symbolic(m, [legacy, selector, provider])
        mask = variable(m, "u64", list(range(64)))
        for cursor in range(count):
            args = (mask, constant("u64", count), constant("u64", cursor))
            old, oldbad = engine.call(legacy["name"], args)
            new, newbad = engine.call(selector["name"], args)
            expected = priority_spec(m, mask, count, cursor)
            require(oldbad == newbad == 0, "possible checked trap")
            require(old == new == expected, "source selector inequivalence")
            rows.append({"count": count, "cursor": cursor, "bdd_namespace_count": count,
                         "result_bdd_ids": list(new[1][:7]),
                         "upper_57_result_bits_zero": all(n == 0 for n in new[1][7:]),
                         "both_trap_bdds_zero": True})
        partition = {"count": count, "cursor_cases": count, **m.invariant(),
                     "symbolic_block_states": len(engine.memo),
                     "maximum_recursive_block_states": engine.max_active}
        partitions.append(partition)
        print(json.dumps({"count_complete": count, "complete_cursor_cases": len(rows),
                          "nodes": partition["nodes"]}, sort_keys=True), flush=True)
        del engine, m, mask
    require(len(rows) == 2080, "complete valid count/cursor partition")
    negative = negative_controls(legacy, selector, provider)
    return {"schema": "heptakernel.ready-selector-source-bdd-equivalence.v2",
            "status": "ALL_U64_INPUT_SOURCE_RELATION_PASS",
            "functions": {f["name"]: identity(f["raw"]) for f in (legacy, selector, provider)},
            "source_semantics": "Explicit unsigned bool/u32/u64 pure-operation fragment in the retained checker; wrap arithmetic and checked logical shifts.",
            "guard_partition": guard, "valid_count_cursor_pairs": 2080,
            "ready_masks_per_pair": "2^64", "source_functions_trap_free_in_partition": True,
            "fls64_all_u64_inputs_equal_bit_length": True, "fls64_BDD": fls_proof,
            "selector_results_equal_independent_cyclic_priority_spec": True,
            "valid_partition": rows,
            "BDD": {"separate_count_namespaces": 64, "count_partitions": partitions,
                    "maximum_nodes": max(p["nodes"] for p in partitions),
                    "maximum_ite_cache": max(p["ite_cache"] for p in partitions),
                    "total_allocated_nodes_across_namespaces": sum(p["nodes"] for p in partitions),
                    "maximum_symbolic_block_states": max(p["symbolic_block_states"] for p in partitions),
                    "all_ordered_reduced_unique": True,
                    "mask_bit_variable_order": "least-significant first"},
            "concrete_boolean_arithmetic_controls": controls, "negative_controls": negative,
            "qualification": {"integer_source_equivalence": True,
                              "external_formal_proof_kernel": False,
                              "HIA_compiler_correctness": False,
                              "machine_code_semantics": False,
                              "atomic_scheduler_or_concurrency": False,
                              "new_native_or_guest_execution": False}}

def main():
    resource.setrlimit(resource.RLIMIT_CPU, (180, 180))
    resource.setrlimit(resource.RLIMIT_AS, (1536 << 20, 1536 << 20))
    resource.setrlimit(resource.RLIMIT_FSIZE, (16 << 20, 16 << 20))
    sys.setrecursionlimit(8000)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--legacy", type=Path, required=True)
    parser.add_argument("--selector", type=Path, required=True)
    parser.add_argument("--provider", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    paths = {name: getattr(args, name).resolve() for name in PINS}
    raws = {name: path.read_bytes() for name, path in paths.items()}
    for name, raw in raws.items():
        info = identity(raw)
        require((info["bytes"], info["sha256"], info["git_blob"]) == PINS[name], "whole fixed source identity "+name)
    out = args.output.resolve()
    require(out.parent.is_dir(), "output parent must already exist")
    require(shutil.disk_usage(out.parent).free >= 64 << 20, "insufficient output space before proof")
    out.mkdir(parents=False, exist_ok=False)
    started = time.monotonic()
    result = {"status": "FAIL", "schema": "heptakernel.ready-selector-source-bdd-equivalence.v2",
              "inputs": {name: {"path": str(paths[name]), **identity(raw)} for name, raw in raws.items()},
              "method": identity(Path(__file__).read_bytes()), "compiler_calls": 0,
              "HIA_native_executions": 0, "old_project_methods_executed": 0, "guest_boots": 0}
    try:
        result.update(prove(raws))
        require(all(path.read_bytes() == raws[name] for name, path in paths.items()), "source postread changed")
        result["complete_original_inputs_postread_equal"] = True
    except BaseException as error:
        result["status"] = "FAIL"
        result["error"] = {"type": type(error).__name__, "message": str(error)}
        raise
    finally:
        result["wall_seconds"] = time.monotonic()-started
        encoded = (json.dumps(result, indent=2, sort_keys=True)+"\n").encode("utf-8")
        require(len(encoded) <= 8 << 20, "result size bound")
        require(shutil.disk_usage(out).free >= 2*len(encoded)+(4 << 20), "insufficient space for complete result")
        temporary = out/"result.json.tmp"
        with temporary.open("xb") as stream:
            require(stream.write(encoded) == len(encoded), "complete result write")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, out/"result.json")
        require((out/"result.json").read_bytes() == encoded, "complete result readback")
    print(json.dumps({"status": result["status"], "valid_count_cursor_pairs": result["valid_count_cursor_pairs"],
                      "ready_masks_per_pair": result["ready_masks_per_pair"],
                      "BDD": result["BDD"], "result": identity((out/"result.json").read_bytes())},
                     sort_keys=True))

if __name__ == "__main__":
    main()
