"""Bounded scalar HIA text interpreter for four hweight exports; no native execution."""
import json
import re

MASK = (1 << 64) - 1
COUNTERS = {"parses": 0, "calls": 0, "returns": 0, "steps": 0}
PREFIX = "native_linux_"
OPERATIONS = ("hweight8", "hweight16", "hweight32", "hweight64")
EXPORTS = tuple(PREFIX + name + "_v1" for name in OPERATIONS)
NAME = r"[a-z][a-z_0-9]*"

def require(test, message):
    if not test:
        raise ValueError(message)

def parse(raw):
    COUNTERS["parses"] += 1
    require(type(raw) is bytes and len(raw) <= 16384 and raw.endswith(b"end\n"), "bounded terminated source")
    require(b"\r" not in raw and b"\n\n" not in raw, "locked line grammar")
    lines = raw.decode("ascii").splitlines()
    require(lines[:2] == ["hia-asm.v1 hepta.hia.program.disjoint.v1 selfhost_elf",
                         "exports(" + ",".join(EXPORTS) + ")"], "exact profile/exports")
    result, function, block, scope = {}, None, False, {}
    for line in lines[2:]:
        match = re.fullmatch(r"fn (" + NAME + r")\(([^()]*)\) -> \(u64\) effects\(trap\) entry\(start\)", line)
        if match:
            require(function is None and match[1] in EXPORTS and match[1] not in result, "exact public functions")
            params = "value:u64"
            require(match[2] == params, "full-width parameter list")
            function = {"name": match[1], "parameters": ("value",),
                        "parameter_text": params, "instructions": []}
            result[match[1]] = function
            block, scope = False, {}
            continue
        require(function is not None, "instruction outside function")
        if line == "end":
            require(block and function["instructions"] and function["instructions"][-1][0] == "ret",
                    "terminated function")
            require(len(function["instructions"]) <= 64, "instruction bound")
            function, block = None, False
            continue
        if line.startswith("block "):
            require(not block and line == "block start(" + function["parameter_text"] + ")", "single exact block")
            block, scope = True, {name: "u64" for name in function["parameters"]}
            continue
        require(block and not (function["instructions"] and function["instructions"][-1][0] == "ret"),
                "single final terminator")
        match = re.fullmatch(r"  ret\((" + NAME + r")\)", line)
        if match:
            require(match[1] in scope, "known return")
            function["instructions"].append(("ret", match[1]))
            continue
        match = re.fullmatch(r"  (" + NAME + r"):u64 = ([a-z.]+)\(([^()]*)\)(?: (\{.*\}))?", line)
        require(match is not None, "scalar instruction")
        name, op, arguments, annotation = match.groups()
        require(name not in scope, "unique SSA")
        if op == "const":
            require(arguments == "", "constant arity")
            require(annotation is not None and re.fullmatch(r'\{"value":[0-9]+\}', annotation),
                    "canonical one-key constant annotation")
            value = json.loads(annotation)
            require(type(value) is dict and set(value) == {"value"}, "literal annotation")
            value = value["value"]
            require(type(value) is int and 0 <= value <= MASK, "literal u64")
            instruction = ("const", name, value)
        else:
            require(op in ("int.add.wrap", "int.sub.wrap", "int.mul.wrap", "bit.and", "int.shr.checked")
                    and annotation is None, "scalar arithmetic/bitwise whitelist")
            args = arguments.split(",")
            require(len(args) == 2 and all(arg in scope for arg in args), "known u64 operands")
            instruction = (op, name, args[0], args[1])
        scope[name] = "u64"
        function["instructions"].append(instruction)
    require(function is None and tuple(result) == EXPORTS, "complete ordered exports")
    return result

def run(program, entry, arguments, *, fuel=64):
    require(type(fuel) is int and 1 <= fuel <= 64, "bounded positive fuel")
    require(type(entry) is str and entry in program, "known entry")
    function = program[entry]
    require(type(arguments) in (tuple, list) and len(arguments) == len(function["parameters"]), "argument count")
    require(all(type(x) is int and 0 <= x <= MASK for x in arguments), "exact raw arguments")
    COUNTERS["calls"] += 1
    values = dict(zip(function["parameters"], arguments))
    for steps, instruction in enumerate(function["instructions"], 1):
        require(steps <= fuel, "fuel")
        COUNTERS["steps"] += 1
        op = instruction[0]
        if op == "ret":
            COUNTERS["returns"] += 1
            return values[instruction[1]], steps
        if op == "const":
            value = instruction[2]
        else:
            left, right = values[instruction[2]], values[instruction[3]]
            if op == "int.add.wrap":
                value = left + right
            elif op == "int.sub.wrap":
                value = left - right
            elif op == "int.mul.wrap":
                value = left * right
            elif op == "bit.and":
                value = left & right
            elif op == "int.shr.checked":
                require(0 <= right < 64, "checked shift")
                value = left >> right
            else:
                raise ValueError("unvalidated operation")
        values[instruction[1]] = value & MASK
    raise ValueError("missing return")
