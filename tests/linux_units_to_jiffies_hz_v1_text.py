#!/usr/bin/env python3
"""Bounded typed interpreter of actual LP64 units-to-jiffies HIA; no machine code."""
import json
import re

MASK = (1 << 64) - 1
U32 = (1 << 32) - 1
MSECS = "native_linux_msecs_to_jiffies_hz_v1"
USECS = "native_linux_usecs_to_jiffies_hz_v1"
CONVERT = "units_jiffies_convert"
GCD = "units_jiffies_gcd"
DIVIDER = "units_jiffies_div_u64_u32"
NAME = r"[A-Za-z_][A-Za-z_0-9]*"
LIMITS = {"u64": MASK, "usize": MASK, "u8": 255, "bool": 1}
SIGNATURES = {
    MSECS: (("u64", "u64", "mutbuf"), ("write", "trap")),
    USECS: (("u64", "u64", "mutbuf"), ("write", "trap")),
    CONVERT: (("u64", "u64", "u64", "u64", "mutbuf"), ("write", "trap")),
    GCD: (("u64", "u64"), ("trap",)),
    DIVIDER: (("u64", "u64"), ("trap",)),
}
INSTRUCTION_FUEL = {MSECS: 16384, USECS: 16384, CONVERT: 16384, GCD: 4096, DIVIDER: 1096}
BLOCK_FUEL = {MSECS: 2048, USECS: 2048, CONVERT: 2048, GCD: 512, DIVIDER: 195}
COUNTERS = {"parses": 0, "calls": 0, "returns": 0, "instructions": 0,
            "blocks": 0, "internal_calls": 0, "stores": 0}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def annotation(text):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, "duplicate annotation key")
            result[key] = value
        return result
    return json.loads(text or "null", object_pairs_hook=unique)


def parameters(text):
    result = []
    for field in text.split(",") if text else ():
        match = re.fullmatch("(" + NAME + r"):(u64|usize|u8|bool|mutbuf)", field)
        require(match is not None, "typed scalar/view parameter")
        result.append(match.groups())
    require(len(result) == len({name for name, _ in result}), "unique parameters")
    return tuple(result)


def arguments(text):
    result = tuple(text.split(",")) if text else ()
    require(all(re.fullmatch(NAME, value) for value in result), "argument names")
    return result


def parse(source):
    COUNTERS["parses"] += 1
    require(type(source) is str and 0 < len(source) <= 24576 and source.endswith("\n"), "complete bounded source")
    lines = source.splitlines()
    require(len(lines) <= 320 and tuple(lines[:2]) == (
        "hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf",
        "exports(" + MSECS + "," + USECS + ")"), "exact public profile")
    functions = {}
    function = block = None
    for line in lines[2:]:
        match = re.fullmatch(r"fn (" + NAME + r")\(([^)]*)\) -> \(u64\) effects\(([^)]*)\) entry\(start\)", line)
        if match:
            require(function is None, "no nested function")
            name, raw_parameters, raw_effects = match.groups()
            require(name in SIGNATURES and name not in functions, "exact unique functions")
            params = parameters(raw_parameters)
            effects = tuple(raw_effects.split(",")) if raw_effects else ()
            require((tuple(t for _, t in params), effects) == SIGNATURES[name], "signature/effects")
            function = {"name": name, "parameters": params, "effects": effects, "blocks": {}}
            functions[name] = function
            block = None
            continue
        if line == "end":
            require(function is not None and block is not None, "complete function")
            function = block = None
            continue
        require(function is not None, "outside function or blank line")
        match = re.fullmatch(r"block (" + NAME + r")\(([^)]*)\)", line)
        if match:
            name, raw_parameters = match.groups()
            require(name not in function["blocks"], "unique block")
            block = {"parameters": parameters(raw_parameters), "lines": []}
            function["blocks"][name] = block
            continue
        require(block is not None and line.startswith("  "), "instruction indentation")
        block["lines"].append(line[2:])
    require(function is None and tuple(functions) == (MSECS, USECS, CONVERT, GCD, DIVIDER), "complete exact functions")
    calls = {name: set() for name in functions}
    for function in functions.values():
        blocks = function["blocks"]
        require(1 <= len(blocks) <= 20 and "start" in blocks, "bounded blocks")
        require(blocks["start"]["parameters"] == function["parameters"], "entry binding")
        for block in blocks.values():
            scope = dict(block["parameters"])
            require(1 <= len(block["lines"]) <= 82, "bounded instructions")
            code = []
            def edge(target, raw_args):
                args = arguments(raw_args)
                require(target in blocks and target != "start", "known non-entry edge")
                require(all(x in scope for x in args), "edge SSA values")
                require(tuple(scope[x] for x in args) == tuple(t for _, t in blocks[target]["parameters"]), "all edge types")
                return target, args
            for index, line in enumerate(block["lines"]):
                last = index == len(block["lines"]) - 1
                match = re.fullmatch("(" + NAME + r"):(u64|usize|u8|bool) = ([a-z.]+)\(([^)]*)\)(?: (\{.*\}))?", line)
                if match:
                    require(not last, "assignment requires terminal")
                    name, typ, op, raw_args, raw_annotation = match.groups()
                    args = arguments(raw_args)
                    require(name not in scope and all(x in scope for x in args), "block-local SSA")
                    types = tuple(scope[x] for x in args)
                    literal = None
                    if op == "const":
                        literal_object = annotation(raw_annotation)
                        require(not args and type(literal_object) is dict and set(literal_object) == {"value"}, "constant annotation")
                        literal = literal_object["value"]
                        require(type(literal) is int and 0 <= literal <= LIMITS[typ], "typed constant range")
                    elif op in ("int.add.wrap", "int.sub.wrap", "int.mul.wrap"):
                        require(raw_annotation is None and typ in ("u64", "usize") and types == (typ, typ), "wrapping arithmetic types")
                    elif op in ("int.shl.checked", "int.shr.checked"):
                        require(raw_annotation is None and typ == "u64" and types == ("u64", "u64"), "checked shift types")
                        require("trap" in function["effects"], "checked shift effect")
                    elif op in ("bit.and", "bit.or"):
                        require(raw_annotation is None and typ == "u64" and types == ("u64", "u64"), "bit operation types")
                    elif op in ("compare.eq", "compare.ne", "compare.lt", "compare.le", "compare.gt", "compare.ge"):
                        require(raw_annotation is None and typ == "bool" and len(types) == 2 and
                                types[0] == types[1] and types[0] in ("u64", "usize"), "unsigned comparison types")
                    elif op == "buffer.len":
                        require(raw_annotation is None and typ == "usize" and types == ("mutbuf",), "view length types")
                    elif op == "int.cast":
                        require(typ == "u8" and types == ("u64",) and annotation(raw_annotation) == {"mode": "wrap"}, "low byte cast")
                    elif op == "call":
                        call = annotation(raw_annotation)
                        require(type(call) is dict and set(call) == {"function"}, "exact named call annotation")
                        literal = call["function"]
                        require(type(literal) is str and literal in SIGNATURES and typ == "u64" and types == SIGNATURES[literal][0], "complete local call signature")
                        require(set(SIGNATURES[literal][1]) <= set(function["effects"]), "call effect inclusion")
                        calls[function["name"]].add(literal)
                    else:
                        raise ValueError("operation outside leaf grammar")
                    scope[name] = typ
                    code.append(("assign", name, typ, op, args, literal))
                    continue
                match = re.fullmatch(r"_ = buffer.store\(([^)]*)\)", line)
                if match:
                    require(not last and {"write", "trap"} <= set(function["effects"]), "store effects and terminal")
                    args = arguments(match.group(1))
                    require(all(x in scope for x in args) and tuple(scope[x] for x in args) == ("mutbuf", "usize", "u8"), "store types")
                    code.append(("store", args))
                    continue
                match = re.fullmatch("branch (" + NAME + ") (" + NAME + r")\(([^)]*)\) (" + NAME + r")\(([^)]*)\)", line)
                if match:
                    condition, yes, yes_args, no, no_args = match.groups()
                    require(last and scope.get(condition) == "bool", "terminal canonical branch")
                    code.append(("branch", condition, (edge(yes, yes_args), edge(no, no_args))))
                    continue
                match = re.fullmatch("jump (" + NAME + r")\(([^)]*)\)", line)
                if match:
                    require(last, "terminal jump")
                    code.append(("jump", edge(*match.groups())))
                    continue
                match = re.fullmatch(r"ret\((" + NAME + r")\)", line)
                if match:
                    require(last and scope.get(match.group(1)) == "u64", "full-word return")
                    code.append(("return", match.group(1)))
                    continue
                raise ValueError("unrecognized instruction or effect")
            require(code[-1][0] in ("branch", "jump", "return"), "terminal required")
            block["instructions"] = tuple(code)
        pending, reached = ["start"], set()
        while pending:
            label = pending.pop()
            if label in reached:
                continue
            reached.add(label)
            terminal = blocks[label]["instructions"][-1]
            if terminal[0] == "branch":
                pending.extend(target for target, _ in terminal[2])
            elif terminal[0] == "jump":
                pending.append(terminal[1][0])
        require(reached == set(blocks), "all blocks reachable")
    require(calls == {MSECS: {CONVERT}, USECS: {CONVERT},
                      CONVERT: {GCD, DIVIDER}, GCD: set(), DIVIDER: set()},
            "exact five-function acyclic local call graph")
    return functions


def checked_value(value, typ):
    if typ == "mutbuf":
        require(type(value) is memoryview and value.ndim == 1 and value.format == "B" and
                value.c_contiguous and not value.readonly, "resident mutable byte view")
    else:
        require(type(value) is int and 0 <= value <= LIMITS[typ], "typed scalar value")
    return value


def run(program, entry, *args, fuel=None, trace_divider=False, trace_gcd=False):
    require(type(entry) is str and entry in SIGNATURES, "declared interpreter entry")
    require(len(args) == len(SIGNATURES[entry][0]), "complete argument count")
    supplied_args = []
    for value, typ in zip(args, SIGNATURES[entry][0]):
        if typ == "mutbuf":
            require(type(value) in (bytearray, memoryview), "mutable byte root")
            value = memoryview(value)
        supplied_args.append(checked_value(value, typ))
    limit = INSTRUCTION_FUEL[entry] if fuel is None else fuel
    require(type(limit) is int and 0 < limit <= INSTRUCTION_FUEL[entry], "bounded requested instruction fuel")
    require(type(trace_divider) is bool and type(trace_gcd) is bool, "explicit trace flags")
    COUNTERS["calls"] += 1
    context = {"instructions": 0, "blocks": 0, "stores": [], "divisions": [],
               "block_visits": {}, "gcd_calls": [], "coefficient_values": [],
               "active_frames_max": 0}

    def execute(name, values, depth):
        require(depth <= 2 and name in program, "three-frame local call bound")
        function = program[name]
        require(len(values) == len(function["parameters"]), "function arity")
        context["active_frames_max"] = max(context["active_frames_max"], depth + 1)
        started = context["instructions"]
        division = None
        gcd_record = None
        if name == GCD:
            gcd_record = {"arguments": tuple(values), "blocks": 0,
                          "common_shifts": 0, "a_shifts": 0, "b_shifts": 0,
                          "subtractions": 0}
            if trace_gcd:
                gcd_record["block_states"] = []
        if name == DIVIDER:
            division = {"arguments": tuple(values), "rounds": 0, "subtract_steps": 0,
                        "max_remainder": 0, "max_candidate": 0, "final_remainder": None}
            if trace_divider:
                division["loop_states"] = []
        label, supplied = "start", tuple(values)
        for _ in range(BLOCK_FUEL[entry] + 1):
            block = function["blocks"][label]
            require(len(supplied) == len(block["parameters"]), "block arity")
            scope = {n: checked_value(v, t) for (n, t), v in zip(block["parameters"], supplied)}
            context["blocks"] += 1
            COUNTERS["blocks"] += 1
            require(context["blocks"] <= BLOCK_FUEL[entry], "transitive block fuel")
            key = name + ":" + label
            context["block_visits"][key] = context["block_visits"].get(key, 0) + 1
            if name == CONVERT and label == "coefficient_value":
                context["coefficient_values"].append({
                    "hz": scope["value_hz"], "unit": scope["value_unit"],
                    "reduced_denominator": scope["value_denominator"],
                    "scale": scope["value_scale"], "shift": scope["value_shift"],
                    "trial_numerator": scope["value_numerator"]})
            if gcd_record is not None:
                gcd_record["blocks"] += 1
                if label in ("common_shift", "a_shift", "b_shift", "subtract"):
                    field = {"common_shift": "common_shifts", "a_shift": "a_shifts",
                             "b_shift": "b_shifts", "subtract": "subtractions"}[label]
                    gcd_record[field] += 1
                if trace_gcd:
                    gcd_record["block_states"].append((label, tuple(supplied)))
            if division is not None:
                if label == "next_bit":
                    division["rounds"] += 1
                elif label == "subtract":
                    division["subtract_steps"] += 1
                elif label == "loop":
                    remainder = scope["loop_remainder"]
                    division["max_remainder"] = max(division["max_remainder"], remainder)
                    division["final_remainder"] = remainder
                    if trace_divider:
                        division["loop_states"].append(tuple(scope[k] for k in
                            ("loop_value", "loop_divisor", "loop_index", "loop_quotient", "loop_remainder")))
            for instruction in block["instructions"]:
                context["instructions"] += 1
                COUNTERS["instructions"] += 1
                require(context["instructions"] <= limit, "transitive instruction fuel")
                kind = instruction[0]
                if kind == "assign":
                    _, target, typ, op, names, literal = instruction
                    operands = tuple(scope[n] for n in names)
                    if op == "const":
                        value = literal
                    elif op == "int.add.wrap":
                        value = (operands[0] + operands[1]) & MASK
                    elif op == "int.sub.wrap":
                        value = (operands[0] - operands[1]) & MASK
                    elif op == "int.mul.wrap":
                        value = (operands[0] * operands[1]) & MASK
                    elif op in ("int.shl.checked", "int.shr.checked"):
                        require(0 <= operands[1] < 64, "checked shift range")
                        value = ((operands[0] << operands[1]) & MASK) if op == "int.shl.checked" else operands[0] >> operands[1]
                    elif op == "bit.and":
                        value = operands[0] & operands[1]
                    elif op == "bit.or":
                        value = operands[0] | operands[1]
                    elif op == "compare.eq":
                        value = int(operands[0] == operands[1])
                    elif op == "compare.ne":
                        value = int(operands[0] != operands[1])
                    elif op == "compare.lt":
                        value = int(operands[0] < operands[1])
                    elif op == "compare.le":
                        value = int(operands[0] <= operands[1])
                    elif op == "compare.gt":
                        value = int(operands[0] > operands[1])
                    elif op == "compare.ge":
                        value = int(operands[0] >= operands[1])
                    elif op == "buffer.len":
                        value = len(operands[0])
                    elif op == "int.cast":
                        value = operands[0] & 255
                    elif op == "call":
                        COUNTERS["internal_calls"] += 1
                        value = execute(literal, operands, depth + 1)
                    else:
                        raise ValueError("unvalidated operation")
                    scope[target] = checked_value(value, typ)
                    if name == CONVERT and target in (
                            "final_multiplier", "adjustment_ceiling",
                            "final_adjustment", "fixed_accumulator", "fixed_result"):
                        require(bool(context["coefficient_values"]), "coefficient observation phase")
                        context["coefficient_values"][-1][target] = value
                    if division is not None and target == "remainder_candidate":
                        division["max_candidate"] = max(division["max_candidate"], value)
                elif kind == "store":
                    view, offset, value = (scope[n] for n in instruction[1])
                    require(type(offset) is int and 0 <= offset < len(view), "checked byte store")
                    view[offset] = value
                    context["stores"].append((offset, value))
                    COUNTERS["stores"] += 1
                elif kind == "branch":
                    condition = scope[instruction[1]]
                    require(type(condition) is int and condition in (0, 1), "canonical branch")
                    label, names = instruction[2][0 if condition else 1]
                    supplied = tuple(scope[n] for n in names)
                    break
                elif kind == "jump":
                    label, names = instruction[1]
                    supplied = tuple(scope[n] for n in names)
                    break
                else:
                    require(kind == "return", "known terminal")
                    value = checked_value(scope[instruction[1]], "u64")
                    if gcd_record is not None:
                        gcd_record["return"] = value
                        gcd_record["instructions"] = context["instructions"] - started
                        context["gcd_calls"].append(gcd_record)
                    if division is not None:
                        division["return"] = value
                        division["instructions"] = context["instructions"] - started
                        context["divisions"].append(division)
                    return value
            else:
                raise ValueError("unterminated block")
        raise ValueError("local block fuel")
    result = execute(entry, tuple(supplied_args), 0)
    COUNTERS["returns"] += 1
    return {"return": result, **context}
