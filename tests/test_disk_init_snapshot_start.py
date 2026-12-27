#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare HIA startup effects under successful, refused and timed-out device responses."""
import argparse
import json
import operator
from pathlib import Path
import re
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import disk_init_snapshot_start as start
from disk_init_boot_observe import require

MASK = (1 << 64) - 1
OPS = {"int.mul.wrap": lambda a, b: (a * b) & MASK, "int.sub.wrap": lambda a, b: (a - b) & MASK,
       "bool.or": operator.or_, "bool.not": operator.not_,
       "compare.eq": operator.eq, "compare.ge": operator.ge, "compare.le": operator.le,
       "compare.lt": operator.lt, "compare.gt": operator.gt, "bit.and": operator.and_,
       "bool.and": operator.and_, "bit.or": operator.or_, "int.shr.checked": operator.rshift,
       "int.shl.checked": operator.lshift, "int.add.wrap": lambda a, b: (a + b) & MASK}


class Device:
    def __init__(self, *, bar=0xc001, retries=0, override=None):
        self.config = {0: 268507892, 8: 16777216, 12: 0, 44: 131072, 16: bar, 4: 0}
        self.ports = {0: 32, 4: 0, 8: 0, 12: 1024, 20: 8192, 24: 0}
        self.ctx = {}
        self.retries = retries
        self.override = override or {}
        self.log = []
        self.reads = 0

    def event(self, name, args):
        if name in ("fail", "device_fail"):
            self.log.append((name, args))
            return args[0]
        if name in ("dma_write32", "x86.fence.mfence"):
            pass
        elif name == "ctx_write":
            self.ctx[args[0]] = args[1]
        elif name == "pci_write16":
            self.config[args[0] & 255] = args[1]
        elif name.startswith("io_write"):
            self.ports[args[1]] = args[2]
        else:
            if name == "context_is_zero":
                result = 1
            elif name == "check_capabilities":
                result = 0
            elif name == "find_device":
                result = 0x80002000
            elif name == "ctx_read":
                result = self.ctx[args[0]]
            elif name.startswith("pci_read"):
                result = self.config[args[0] & 255]
            else:
                require(name.startswith("io_read"), "unknown driver function " + name)
                result = self.ports[args[1]]
                if args[1] == 18 and self.retries:
                    result = 1
                    self.retries -= 1
            result = self.override.get(self.reads, result)
            self.reads += 1
            self.log.append((name, args, result))
            return result
        self.log.append((name, args))
        return 0


def arguments(text):
    return tuple(field.split(":")[0] for field in text.split(",") if field)


def parse(data, selected=("initialize", *start.STAGES)):
    result = {}
    for fn in data.decode().split("\nfn ")[1:]:
        name = fn.split("(", 1)[0]
        if name not in selected:
            continue
        header, *rest = fn.split("\nblock ")
        blocks = {}
        for item in rest:
            label, *lines = item.split("\nend")[0].strip().splitlines()
            key, fields = label[:-1].split("(")
            code = []
            for line in lines[:-1]:
                dst, op, fields_in, meta = re.fullmatch(r"  (\w+)(?::\w+)? = ([\w.]+)\(([^)]*)\)(.*)", line).groups()
                code.append((dst, op, arguments(fields_in), json.loads(meta) if meta else {}))
            last = lines[-1].strip()
            edges = [(dest, arguments(fields)) for dest, fields in re.findall(r"(\w+)\(([^)]*)\)", last)]
            cond = last.split()[1] if last.startswith("branch ") else None
            require(len(edges) == 1 + int(cond is not None), "unexpected driver terminator")
            blocks[key] = (arguments(fields), code, cond, edges)
        result[name] = (header.partition(" entry(")[2][:-1], blocks)
    return result


def run(program, device, name="initialize", values=()):
    current, blocks = program[name]
    for _ in range(25000):
        params, code, cond, edges = blocks[current]
        env = dict(zip(params, values, strict=True))
        for dest, op, fields, meta in code:
            args = tuple(env[k] for k in fields)
            if op == "const":
                value = meta["value"]
            elif op == "call":
                callee = meta["function"]
                value = run(program, device, callee, args) if callee in program else device.event(callee, args)
            elif op == "int.cast":
                require(meta == {"mode": "wrap"} and len(args) == 1, "unexpected PCI conversion")
                value = args[0] & 0xffffffff
            elif op.startswith("x86."):
                value = device.event(op, args)
            else:
                if op.endswith(".checked"):
                    require(0 <= args[1] < 64, "overshift")
                value = OPS[op](*args)
            env[dest] = value
        current, fields = edges[0 if cond is None or env[cond] else 1]
        values = tuple(env[k] for k in fields)
        if current == "ret":
            return values[0]
    raise ValueError("runaway startup model")


def model():
    before = parse(start.reader.source(True))
    after = parse(start.source())

    def compare(**options):
        base = Device(**options)
        candidate = Device(**options)
        expected = run(before, base)
        observed = run(after, candidate)
        require(expected == observed and vars(base) == vars(candidate), f"changed startup for {options}")
        return observed, base.log

    status, log = compare()
    require(status == 0 and sum(row[0] == "dma_write32" for row in log) == 9218 and
            sum(row[0] == "x86.fence.mfence" for row in log) == 2, "ordinary queue initialization changed")
    cases = 1
    for bar in (1, 253, 257, 258, 65509, 65513, 0x10001):
        require(compare(bar=bar)[0] == (0 if bar in (257, 65509) else (-19 & MASK)), "port guard")
        cases += 1
    for retries in (1, 1023, 1024):
        require(compare(retries=retries)[0] == (0 if retries < 1024 else (-5 & MASK)), "reset budget")
        cases += 1
    statuses = {status}
    for idx, (name, args, value) in enumerate(row for row in log if len(row) == 3):
        alternate = 0 if name in ("find_device", "context_is_zero") else value ^ 1
        statuses.add(compare(override={idx: alternate})[0])
        cases += 1
    require(statuses == {0, -19 & MASK, -16 & MASK, -5 & MASK}, "startup refusal set")
    return cases


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--build", type=Path, required=True, help="existing Snap-call build")
    parser.add_argument("--compiler", type=Path, required=True)
    args = parser.parse_args()
    cases = model()
    refused = 0
    with tempfile.TemporaryDirectory() as tmp:
        output = Path(tmp)
        predecessor = output / "snapshot-import.o"
        predecessor.write_bytes((args.build / predecessor.name).read_bytes())
        start.compile_owner(output, args.compiler, predecessor)
        evidence = start.evidence()
        _, proof = start.verified(output, evidence)
        for name in start.FILES:
            path = output / name
            data = path.read_bytes()
            path.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
            try:
                start.verified(output, evidence)
            except ValueError:
                refused += 1
            else:
                raise ValueError("accepted altered startup file " + name)
            path.write_bytes(data)
        for field in evidence:
            try:
                start.verified(output, {**evidence, field: "0" * 64})
            except ValueError:
                refused += 1
            else:
                raise ValueError("accepted altered startup evidence " + field)
        print(json.dumps(dict(status="PASS", cases=cases, refused=refused, **proof), sort_keys=True))


if __name__ == "__main__":
    main()
