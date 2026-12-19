#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Construct pinned compiler source as data; no project imports or subject calls.

Authored compiler functions are parsed into AST and lowered into data, never
executed as Python functions. This grants no VerifiedProgram or native
execution authority. Exact source relations accompany this new constructor.
"""
from __future__ import annotations
import argparse
import ast
from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import resource
import signal
import stat
import struct
import sys
import time

EXPECTED_SOURCE_SHA256 = "42f8cccca8b084f42b40a30c3db19df1ffca069295d04666c5290f752e4a9715"
ORIGINAL_IMAGE_SHA256_REFERENCE = "970a16f48687678c0df1b307a987ef9651d81481c70563af1cf4c92c536a70f4"
HEADER = b"hia-asm.v1 hepta.hia.program.v8 selfhost\n"
DERIVED_HEADER = b"hia-asm.v1 hepta.hia.link-compiler.v1 selfhost_exec\n"
EXPECTED_SHAPE = {"functions": 133, "blocks": 1847, "ops": 9560}
MAX_SOURCE_BYTES = 1 << 20
MAX_DOCUMENT_BYTES = 16 << 20
MAX_OUTPUT_TOTAL = 24 << 20
MAX_WALL_SECONDS = 120
WIRE_HEADER = "hia-asm.v1"
PROFILE = "hepta.hia.program.kernel-tlb.v1"
TYPES = {}
BASE_LAYOUT = {}
FRAME_ENCODING = b""
IRQ_ENCODING = b""
_REGISTERS = {}
_CONDITIONS = {}
_SYMBOL = None
MAX_CODE_BYTES = 64 << 20
START = None
OUTPUT_BYTES = 0

class ConstructionRejected(ValueError):
    pass

class MachineEncodingError(ValueError):
    pass

def identity(raw):
    return {"bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "git_blob": hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()}

def require(ok, message):
    if not ok:
        raise ConstructionRejected(message)

def checkpoint():
    require(START is not None and time.monotonic() - START < MAX_WALL_SECONDS,
            "construction time budget")

def read_regular(path, maximum):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and 0 <= before.st_size <= maximum,
                "regular-file or extent bound")
        remaining = before.st_size + 1
        parts = []
        while remaining:
            part = os.read(fd, min(65536, remaining))
            if not part:
                break
            parts.append(part)
            remaining -= len(part)
        raw = b"".join(parts)
        after = os.fstat(fd)
        require(len(raw) == before.st_size, "input grew or shortened")
        require((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) ==
                (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns),
                "input changed while reading")
        return raw
    finally:
        os.close(fd)

def write_data(output, name, raw):
    global OUTPUT_BYTES
    require(type(raw) is bytes and "/" not in name and name not in {"", ".", ".."},
            "output contract")
    require(len(raw) <= MAX_DOCUMENT_BYTES and OUTPUT_BYTES + len(raw) <= MAX_OUTPUT_TOTAL,
            "output extent budget")
    fd = os.open(output / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        view = memoryview(raw)
        while view:
            size = os.write(fd, view)
            require(size > 0, "short output write")
            view = view[size:]
    finally:
        os.close(fd)
    OUTPUT_BYTES += len(raw)
    require(read_regular(output / name, len(raw)) == raw, "output readback mismatch")
    return identity(raw)

def json_data(value):
    return (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True,
                       allow_nan=False) + "\n").encode("ascii")

def assignment(tree, name):
    found = [n.value for n in tree.body if isinstance(n, ast.Assign) and len(n.targets) == 1
             and isinstance(n.targets[0], ast.Name) and n.targets[0].id == name]
    require(len(found) == 1, "unique literal assignment " + name)
    return found[0]

def assignments(tree, name):
    return [n for n in tree.body
            if (isinstance(n, ast.Assign) and len(n.targets) == 1
                and isinstance(n.targets[0], ast.Name) and n.targets[0].id == name)
            or (isinstance(n, ast.AugAssign) and isinstance(n.target, ast.Name)
                and n.target.id == name)]

def data_expression(node, env, calls=None):
    """Only fixed literal construction expressions; no eval/exec or AST execution."""
    calls = {} if calls is None else calls
    if isinstance(node, ast.Constant):
        require(type(node.value) in (int, bool, str, bytes, type(None)), "literal type")
        return node.value
    if isinstance(node, ast.Name):
        require(node.id in env, "unbound data name " + node.id)
        return env[node.id]
    if isinstance(node, (ast.List, ast.Tuple)):
        result = []
        for item in node.elts:
            if isinstance(item, ast.Starred):
                value = data_expression(item.value, env, calls)
                require(type(value) in (dict, list, tuple), "literal star")
                result.extend(value)
            else:
                result.append(data_expression(item, env, calls))
        return tuple(result) if isinstance(node, ast.Tuple) else result
    if isinstance(node, ast.Dict):
        require(all(k is not None for k in node.keys), "dict expansion")
        return {data_expression(k, env, calls): data_expression(v, env, calls)
                for k, v in zip(node.keys, node.values, strict=True)}
    if isinstance(node, ast.BinOp):
        left, right = data_expression(node.left, env, calls), data_expression(node.right, env, calls)
        if isinstance(node.op, ast.Add):
            require(type(left) is type(right) and type(left) in (int, str, bytes, list, tuple),
                    "literal addition")
            result = left + right
            require(type(result) is int or len(result) <= MAX_SOURCE_BYTES, "literal extent")
            return result
        require(type(left) is int and type(right) is int, "integer construction")
        if isinstance(node.op, ast.LShift):
            require(0 <= right <= 64, "literal shift")
            return left << right
        if isinstance(node.op, ast.Mult):
            return left * right
        if isinstance(node.op, ast.Sub):
            return left - right
        raise ConstructionRejected("literal binary operator")
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.USub):
        operand = data_expression(node.operand, env, calls)
        require(type(operand) is int, "literal unary")
        return -operand
    if isinstance(node, ast.Call):
        require(not node.keywords and not any(isinstance(x, ast.Starred) for x in node.args),
                "literal call syntax")
        args = [data_expression(x, env, calls) for x in node.args]
        if (isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "bytes" and node.func.attr == "fromhex"):
            require(len(args) == 1 and type(args[0]) is str and len(args[0]) < 16384,
                    "fixed byte literal")
            return bytes.fromhex(args[0])
        require(isinstance(node.func, ast.Name) and node.func.id in calls,
                "unlisted data-construction call")
        return calls[node.func.id](*args)
    raise ConstructionRejected("data-expression node " + type(node).__name__)

def source_value(tree, env=None, calls=None):
    env = {} if env is None else dict(env)
    result = None
    for node in assignments(tree, "SOURCE"):
        if isinstance(node, ast.Assign):
            require(result is None, "SOURCE reassignment")
            result = data_expression(node.value, env, calls)
        else:
            require(isinstance(node.op, ast.Add) and type(result) is str, "SOURCE augmentation")
            result += data_expression(node.value, env, calls)
    require(type(result) is str and len(result.encode("utf-8")) <= MAX_SOURCE_BYTES, "SOURCE extent")
    return result

def first_source_value(tree, calls=None):
    rows = assignments(tree, "SOURCE")
    require(rows and isinstance(rows[0], ast.Assign), "initial SOURCE literal")
    return data_expression(rows[0].value, {}, calls)

def packed_lines(raw):
    return "\n    ".join(
        f"emit_bytes(o, w, {int.from_bytes(raw[i:i+8], 'little')}, {len(raw[i:i+8])})"
        for i in range(0, len(raw), 8))

def fixed_loop_dictionary(tree, target_names):
    rows = [n for n in tree.body if isinstance(n, ast.For) and isinstance(n.target, ast.Tuple)
            and [x.id for x in n.target.elts if isinstance(x, ast.Name)] == target_names]
    require(len(rows) == 1, "fixed byte expansion")
    it = rows[0].iter
    require(isinstance(it, ast.Call) and not it.args and not it.keywords
            and isinstance(it.func, ast.Attribute) and it.func.attr == "items"
            and isinstance(it.func.value, ast.Dict), "fixed dictionary iteration")
    return data_expression(it.func.value, {})

def literal_helpers(trees):
    owned_tree = trees["tools/hia_selfhost_owned_elf.py"]
    owned = first_source_value(owned_tree)
    for token, raw in fixed_loop_dictionary(owned_tree, ["_token", "_data"]).items():
        owned = owned.replace(token, packed_lines(raw))
    chain_tree = trees["tools/hia_selfhost_chain_elf.py"]
    chain = first_source_value(chain_tree)
    for token, raw in fixed_loop_dictionary(chain_tree, ["_token", "_bytes"]).items():
        chain = chain.replace(token, str(int.from_bytes(raw, "little")))
    fragments = {"push": chain_push_data(), "pop": chain_pop_data(),
                 "drop": chain_drop_data(), "head": chain_head_data(),
                 "is_empty": chain_is_empty_data()}
    chain += "\n".join(chain_fragment_data(name, *parts) for name, parts in fragments.items())
    names = source_value(trees["tools/hia_selfhost_names.py"],
                         calls={"_reserved_source": reserved_source_data})
    exports_tree = trees["tools/hia_selfhost_exports.py"]
    exports = first_source_value(exports_tree, {"_hooks": export_hooks_data})
    section_names = data_expression(assignment(exports_tree, "_data"), {})
    require(type(section_names) is bytes and len(section_names) == 60, "export section names")
    exports = exports.replace("EXPORT_SECTION_NAMES", packed_lines(section_names))
    cli = source_value(trees["tools/hia_selfhost_cli.py"],
                       calls={"_header": cli_header_data, "_bytes": cli_bytes_data})
    return {
        "OWNED_ELF_SOURCE": owned, "CHAIN_ELF_SOURCE": chain,
        "MULTI_RESULT_SOURCE": source_value(trees["tools/hia_selfhost_multi_results.py"]),
        "SIGNED_SOURCE": source_value(trees["tools/hia_selfhost_signed.py"]),
        "TRAP_SOURCE": source_value(trees["tools/hia_selfhost_traps.py"]),
        "RETURNED_LOAN_SOURCE": source_value(trees["tools/hia_selfhost_returned_loans.py"]),
        "CLI_SOURCE": cli, "NAMES_SOURCE": names, "EXPORTS_SOURCE": exports,
    }, fragments

def prepare_source_data(trees):
    global TYPES, BASE_LAYOUT, FRAME_ENCODING, IRQ_ENCODING, _REGISTERS, _CONDITIONS, _SYMBOL
    global MSR_WORDS, IDTR_WORDS, IRETQ_WORD, TR_WORDS, KERNEL_FRAME_WORD, KERNEL_IRQ_WORD
    global CANDIDATE_WORKSPACE, CANDIDATE_FUNCTIONS, CANDIDATE_BLOCKS
    global CANDIDATE_INSTRUCTIONS, CANDIDATE_RELOCATIONS, CANDIDATE_EXPORTS, RELOCATION_RECORD_BYTES
    gen = trees["tools/generate_hia_selfhost.py"]
    TYPES = data_expression(assignment(gen, "TYPES"), {})
    words_list = None
    for node in assignments(gen, "WORDS"):
        value = data_expression(node.value, {"TYPES": TYPES})
        if isinstance(node, ast.Assign):
            require(words_list is None and type(value) is list, "initial WORDS")
            words_list = value
        else:
            require(isinstance(node.op, ast.Add), "WORDS augmentation")
            words_list += value
    require(len(words_list) == len(set(words_list)), "unique baseline keywords")
    words = {s: i + 300 for i, s in enumerate(words_list)}
    BASE_LAYOUT = {}
    wanted = {"FBASE", "FSTRIDE", "BBASE", "BSTRIDE", "VBASE", "ARGS", "FIXBASE", "CBASE", "CSTATE",
              "CAPBASE", "KBASE", "CAPTMP", "QBASE", "ORIGINBASE", "BLOCKORIGIN"}
    for node in gen.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Tuple):
            names = [x.id for x in node.targets[0].elts if isinstance(x, ast.Name)]
            if set(names) <= wanted:
                values = data_expression(node.value, {})
                require(len(names) == len(values), "layout literal arity")
                BASE_LAYOUT.update(zip(names, values, strict=True))
    require(set(BASE_LAYOUT) == wanted, "complete baseline layout")
    machine = trees["hepta/hia_machine_x64.py"]
    reg_comp = assignment(machine, "_REGISTERS")
    require(isinstance(reg_comp, ast.DictComp) and len(reg_comp.generators) == 1,
            "fixed register dictionary")
    enum_call = reg_comp.generators[0].iter
    require(isinstance(enum_call, ast.Call) and isinstance(enum_call.func, ast.Name)
            and enum_call.func.id == "enumerate" and len(enum_call.args) == 1,
            "fixed register enumeration")
    _REGISTERS = {name: i for i, name in enumerate(data_expression(enum_call.args[0], {}))}
    _CONDITIONS = data_expression(assignment(machine, "_CONDITIONS"), {})
    regex_call = assignment(machine, "_SYMBOL")
    require(isinstance(regex_call, ast.Call) and len(regex_call.args) == 1, "fixed symbol regex")
    _SYMBOL = re.compile(data_expression(regex_call.args[0], {}))
    q = trees["tools/qualify_hia_kernel_selfhost_invlpg.py"]
    CANDIDATE_WORKSPACE = data_expression(assignment(q, "CANDIDATE_WORKSPACE"), {})
    CANDIDATE_FUNCTIONS = data_expression(assignment(q, "CANDIDATE_FUNCTIONS"), {})
    CANDIDATE_BLOCKS = data_expression(assignment(q, "CANDIDATE_BLOCKS"), {})
    CANDIDATE_INSTRUCTIONS = data_expression(assignment(q, "CANDIDATE_INSTRUCTIONS"), {})
    CANDIDATE_RELOCATIONS = data_expression(assignment(q, "CANDIDATE_RELOCATIONS"), {})
    CANDIDATE_EXPORTS = data_expression(assignment(q, "CANDIDATE_EXPORTS"), {})
    RELOCATION_RECORD_BYTES = data_expression(assignment(q, "RELOCATION_RECORD_BYTES"), {})
    require((CANDIDATE_WORKSPACE, CANDIDATE_FUNCTIONS, CANDIDATE_BLOCKS,
             CANDIDATE_INSTRUCTIONS, CANDIDATE_RELOCATIONS, CANDIDATE_EXPORTS, RELOCATION_RECORD_BYTES)
            == (2097152, 192, 2048, 10000, 16000, 128, 16), "candidate capacities")
    MSR_WORDS = data_expression(assignment(trees["tools/hia_kernel_selfhost_msr.py"], "WORDS"), {})
    IDTR_WORDS = data_expression(assignment(trees["tools/hia_kernel_selfhost_idtr.py"], "WORDS"), {})
    IRETQ_WORD = data_expression(assignment(trees["tools/hia_kernel_selfhost_iretq.py"], "WORD"), {})
    TR_WORDS = data_expression(assignment(trees["tools/hia_kernel_selfhost_tr.py"], "WORDS"), {})
    frame_tree = trees["tools/hia_kernel_selfhost_kernel_frame.py"]
    irq_tree = trees["tools/hia_kernel_selfhost_kernel_irq.py"]
    KERNEL_FRAME_WORD = data_expression(assignment(frame_tree, "WORD"), {})
    KERNEL_IRQ_WORD = data_expression(assignment(irq_tree, "WORD"), {})
    FRAME_ENCODING = data_expression(assignment(frame_tree, "ENCODING"), {})
    save = data_expression(assignment(irq_tree, "SAVE"), {})
    dispatch = data_expression(assignment(irq_tree, "DISPATCH"), {})
    precheck_node = assignment(irq_tree, "PRECHECK")
    require(isinstance(precheck_node, ast.Subscript) and isinstance(precheck_node.slice, ast.Slice)
            and precheck_node.slice.lower is None and precheck_node.slice.step is None,
            "fixed precheck slice")
    upper = precheck_node.slice.upper
    require(isinstance(upper, ast.Call) and len(upper.args) == 1, "fixed precheck endpoint")
    endpoint = data_expression(upper.args[0], {})
    IRQ_ENCODING = save + FRAME_ENCODING[:FRAME_ENCODING.index(endpoint)] + dispatch + FRAME_ENCODING
    helpers, fragments = literal_helpers(trees)
    effects_tree = trees["tools/hia_selfhost_effects.py"]
    effects_literal = source_value(effects_tree)
    effects = data_expression(assignment(effects_tree, "OPERATION_EFFECTS"), {})
    source = source_value(gen, {**helpers, "W": words},
                          {"effect_source": lambda table: effect_source_data(table, effects_literal, effects)})
    limits_tree = trees["tools/hia_selfhost_limits.py"]
    constants = dict(BASE_LAYOUT)
    for name in ("MAX_INSTRUCTIONS", "MAX_CORE_NODES", "MAX_RELOCATIONS"):
        constants[name] = data_expression(assignment(limits_tree, name), {})
    return source, words, constants, fragments


PINNED_FILES = {'tools/qualify_hia_kernel_selfhost_invlpg.py': {'bytes': 72504, 'sha256': '551ab8adffba20166dfdab29496a61af8df5408e0eb74a0c806dffdab21b2397', 'git_blob': '3b9656ec8504591ca7ecbdd2a936fa56288db07d'}, 'tools/generate_hia_selfhost.py': {'bytes': 86483, 'sha256': '3c31aebb1114987142c14742cd10ee3efb6967fb25b74c7d1fdb5620947466a0', 'git_blob': '5a509c2592420c6fcb869be2dc41da2e1630a419'}, 'tools/hia_selfhost_multi_results.py': {'bytes': 21747, 'sha256': '59163d4a11bc7fdf21ce4cee3bda75ffce5c0de371ac58d1e65fa7f87673274f', 'git_blob': '1dac7fb2fb0985076288e9ca6a8fd62a8bc081dc'}, 'tools/hia_selfhost_signed.py': {'bytes': 3642, 'sha256': 'eb3140aed200e975f613b68b9e4d386dd3a8343596439dfa747646e93c40b555', 'git_blob': 'd831a704c6e21eb9d2bcf145d18a229c53916b5d'}, 'tools/hia_selfhost_names.py': {'bytes': 45863, 'sha256': '09f5f8c2f2ef8220622be4daf9d921a8ca8d6264bb7e3de62e4dc5697a96efb7', 'git_blob': '94c556243893e7e2aac74e5452bdd2ebe2324a18'}, 'tools/hia_selfhost_exports.py': {'bytes': 6932, 'sha256': 'd429d405c30cdfda9c9ed8141591c9803cf2a5670459d7eecf34e85230537382', 'git_blob': '59d0e454e7c562d962b821b5417b03de64dfaa0b'}, 'tools/hia_selfhost_limits.py': {'bytes': 1853, 'sha256': 'e232997b64253b8f8150785b8947f78d91dfe93a0b41537edc54eaeede52a055', 'git_blob': '5705a617e63d0e5f65766ab85b7588f7b9b73d66'}, 'tools/hia_selfhost_owned_elf.py': {'bytes': 7494, 'sha256': '7faa48f93664b3804d250d29dd6bd7a7c0b58b13e6c9849445b3ab19ac09f0ff', 'git_blob': '01e8d83ecb086f7ab6ea1dc6949711aa645eca3d'}, 'tools/hia_selfhost_chain_elf.py': {'bytes': 6721, 'sha256': 'b928ce29d26ecf24c390b70c924ee57957550f20696e1537657364a084421f00', 'git_blob': '227764f9febde969b2e1fda68932924926252667'}, 'tools/hia_selfhost_effects.py': {'bytes': 13948, 'sha256': '7e4297659c6108767e593e43c36f247fb8dfd1b192b95e80ccea72ca0b9709cf', 'git_blob': '63016aaf9a70f6c97c2fa4ada89c06da3a2e0f05'}, 'tools/hia_selfhost_keywords.py': {'bytes': 14062, 'sha256': 'bdf6d9f8747ff0ae037e6b28b59dee38dbab91fedf30c443e2d09ea88f468bd7', 'git_blob': '4387f62dfba97afdab0405f4e19d7ff8d98fac40'}, 'tools/hia_selfhost_traps.py': {'bytes': 10231, 'sha256': '9f13ce716c8a7018f53e0586a568b322384be83c8199175af597692723ee67c0', 'git_blob': 'a81df7502219caa20923b8a04cf304f4add479a9'}, 'tools/hia_selfhost_returned_loans.py': {'bytes': 11401, 'sha256': '2c71acbaf736dc5a01d9fc7c12cab40c451bc1f5ae686c2def30521ac0136ddb', 'git_blob': '5d72d7c407d4aeb59947fb2ee68b4e42b3514dcb'}, 'tools/hia_selfhost_cli.py': {'bytes': 4124, 'sha256': 'bad278f878746841f284a290bcaef473b309b4eb13ef126f81e7de0c88c6d02f', 'git_blob': '3c395f9a44754c4bf4709e91e9efabb3c0fb082c'}, 'hepta/hia_machine_x64.py': {'bytes': 16497, 'sha256': 'e9d0eb4a0e014fc2abffe9661a035ce1da2515530a0d3d7900738a8bcd9b902f', 'git_blob': '2bfdcd0fbb5787dde04f7123ee7af3729604c365'}, 'hepta/hia_agent_assembly.py': {'bytes': 15216, 'sha256': 'e37095496bf159ad573a31214d4d73e916648b4f0664edb541014f54681fbc03', 'git_blob': 'aa4462d5ee8cd29df1a9cd9762e1edcb6dd00a3f'}, 'tools/hia_kernel_selfhost_msr.py': {'bytes': 5984, 'sha256': 'e8abe505949aea0e13bbe44771397845778ad60c11872828dff40e7bb6d7d75e', 'git_blob': 'fb5b548a1b45426aae870041b91dc2b273e434f8'}, 'tools/hia_kernel_selfhost_idtr.py': {'bytes': 4832, 'sha256': '6d4742604b192d79d88e9dd813f85b1082def530fa24d87b16a491288951dc57', 'git_blob': '07f31ce79ee0844eb812015b3c6e449c5efad3df'}, 'tools/hia_kernel_selfhost_iretq.py': {'bytes': 8907, 'sha256': '69e6b1e6070d64d3d0ca61a135c8a4c741e367918238b08632e42ed168adaff8', 'git_blob': '10c8da1ff55e13f876016e495578b918baf1e2f3'}, 'tools/hia_kernel_selfhost_tr.py': {'bytes': 5399, 'sha256': 'b300798e5a4e5f9d8745e6e6c1e429e9c5510969b2a596ff118ea5322e80ff41', 'git_blob': 'b853d5563b923107fc26e471a2c0974501ee4378'}, 'tools/hia_kernel_selfhost_kernel_frame.py': {'bytes': 7250, 'sha256': '7a504a2099c37b7cd0c6a5a63f6d170a005db36e5069a9037a4b97a8ce3daff5', 'git_blob': '1c877753070d215408c7f58d588f58abe39e5a45'}, 'tools/hia_kernel_selfhost_kernel_irq.py': {'bytes': 6686, 'sha256': '505a55cf5a6dcc5241cb8b9bb1f95669a662b21dbd17eafe474413c176ae0b19', 'git_blob': '10e9cff18b718ac3fd6a2ecb053b66b9694d6fbe'}}


def _reg(value):
    if type(value) is not str or value not in _REGISTERS:
        raise MachineEncodingError("unknown x86-64 register")
    return _REGISTERS[value]


def _s32(value):
    if type(value) is not int or not -(1 << 31) <= value < 1 << 31:
        raise MachineEncodingError("operand is outside signed disp32/imm32")
    return struct.pack("<i", value)


def _condition(value):
    if type(value) is not str or value not in _CONDITIONS:
        raise MachineEncodingError("unknown x86-64 condition")
    return _CONDITIONS[value]


class DataCode:

    def __init__(self, *, scratch_registers=None, move_immediate="movabs", alu_immediate="imm32"):
        # Both registers are explicit scratch operands, never implicit ISA or
        # SysV argument/result registers. Only a complete bijection is admitted.
        mapping = {"r10": "r10", "r11": "r11"} if scratch_registers is None else scratch_registers
        if (type(mapping) is not dict or set(mapping) != {"r10", "r11"}
                or any(type(value) is not str for value in mapping.values())
                or set(mapping.values()) != {"r10", "r11"}):
            raise MachineEncodingError("scratch registers must bijectively rename r10/r11")
        if type(move_immediate) is not str or move_immediate not in {"movabs", "mov32_if_exact"}:
            raise MachineEncodingError("unreviewed immediate move selection")
        if type(alu_immediate) is not str or alu_immediate not in {"imm32", "imm8_if_exact"}:
            raise MachineEncodingError("unreviewed immediate arithmetic selection")
        self.scratch_registers = dict(mapping)
        self.move_immediate, self.alu_immediate = move_immediate, alu_immediate
        self.data = bytearray()
        self.labels = {}
        self.fixups = []
        self.relocations = []

    def _reg(self, value):
        # Check type first so malformed/unhashable operands retain typed errors.
        if type(value) is not str:
            raise MachineEncodingError("unknown x86-64 register")
        return _reg(self.scratch_registers.get(value, value))

    def emit(self, value):
        if type(value) not in (bytes, bytearray):
            raise MachineEncodingError("encoded instructions must be bytes")
        if len(value) > MAX_CODE_BYTES - len(self.data):
            raise MachineEncodingError("x86-64 image exceeds code byte limit")
        self.data.extend(value)

    def _rr(self, opcode, reg, rm, *, wide=True):
        r, m = self._reg(reg), self._reg(rm)
        rex = 0x40 | (8 if wide else 0) | ((r >> 3) << 2) | (m >> 3)
        self.emit(bytes([rex]) + opcode + bytes([0xc0 | ((r & 7) << 3) | (m & 7)]))

    def _mem(self, opcode, reg, base, disp=0, *, wide=True):
        r, b = self._reg(reg), self._reg(base)
        displacement = _s32(disp)
        rex = 0x40 | (8 if wide else 0) | ((r >> 3) << 2) | (b >> 3)
        modrm = 0x80 | ((r & 7) << 3) | (b & 7)
        sib = b"\x24" if b & 7 == 4 else b""
        self.emit(bytes([rex]) + opcode + bytes([modrm]) + sib + displacement)

    def label(self, name):
        if type(name) is not str or not name or len(name) > 512 or name in self.labels:
            raise MachineEncodingError("empty, oversized or duplicate machine label")
        self.labels[name] = len(self.data)

    def _branch(self, prefix, target):
        if type(target) is not str or not target or len(target) > 512:
            raise MachineEncodingError("invalid branch target")
        self.emit(prefix)
        self.fixups.append((len(self.data), target))
        self.emit(b"\0" * 4)

    def jmp(self, target):
        self._branch(b"\xe9", target)

    def jcc(self, condition, target):
        self._branch(bytes([0x0f, 0x80 + _condition(condition)]), target)

    def call(self, symbol):
        if type(symbol) is not str or _SYMBOL.fullmatch(symbol) is None:
            raise MachineEncodingError("invalid call symbol")
        self.emit(b"\xe8")
        self.relocations.append({"offset": len(self.data), "symbol": symbol,
                                 "type": 4, "addend": -4})
        self.emit(b"\0" * 4)

    def mov_rr(self, dst, src):
        self._rr(b"\x89", src, dst)

    def mov_imm(self, dst, value):
        reg = self._reg(dst)
        if type(value) is not int or not -(1 << 63) <= value < 1 << 64:
            raise MachineEncodingError("immediate is outside the 64-bit word")
        if self.move_immediate == "mov32_if_exact" and 0 <= value < 1 << 32:
            # A 32-bit destination write zero-extends and MOV leaves flags alone.
            prefix = b"\x41" if reg >= 8 else b""
            self.emit(prefix + bytes([0xb8 + (reg & 7)]) + struct.pack("<I", value))
        else:
            self.emit(bytes([0x48 | (reg >> 3), 0xb8 + (reg & 7)]) +
                      struct.pack("<Q", value & ((1 << 64) - 1)))

    def load(self, dst, base, disp=0):
        self._mem(b"\x8b", dst, base, disp)

    def store(self, base, disp, src):
        self._mem(b"\x89", src, base, disp)

    def test(self, left, right): self._rr(b"\x85", right, left)

    def alu_imm(self, op, dst, value):
        groups = {"add": 0, "or": 1, "and": 4, "sub": 5, "xor": 6, "cmp": 7}
        if type(op) is not str or op not in groups:
            raise MachineEncodingError("unsupported immediate ALU operation")
        r = self._reg(dst)
        immediate = _s32(value)
        compact = self.alu_immediate == "imm8_if_exact" and -128 <= value <= 127
        if compact:
            immediate = struct.pack("<b", value)
        self.emit(bytes([0x48 | (r >> 3), 0x83 if compact else 0x81,
                         0xc0 | (groups[op] << 3) | (r & 7)]) + immediate)

    def push(self, reg):
        r = self._reg(reg)
        self.emit((b"\x41" if r >= 8 else b"") + bytes([0x50 + (r & 7)]))

    def pop(self, reg):
        r = self._reg(reg)
        self.emit((b"\x41" if r >= 8 else b"") + bytes([0x58 + (r & 7)]))

    def ret(self): self.emit(b"\xc3")

    def leave(self): self.emit(b"\xc9")

    def ud2(self): self.emit(b"\x0f\x0b")

    def finalize(self):
        if len(self.data) > MAX_CODE_BYTES:
            raise MachineEncodingError("x86-64 image exceeds code byte limit")
        result = bytearray(self.data)
        for offset, target in self.fixups:
            if target not in self.labels:
                raise MachineEncodingError("unresolved machine label: " + target)
            result[offset:offset + 4] = _s32(self.labels[target] - (offset + 4))
        return bytes(result), [dict(row) for row in self.relocations]


def chain_push_data():
    # Inline entry: caller RSP is 16-byte aligned; preserve the two consumed
    # descriptors across calloc in exactly 32 bytes, including alignment pad.
    c = DataCode()
    c.alu_imm("sub", "rsp", 8)
    c.push("rdi"); c.push("rsi"); c.push("rdx")
    c.mov_imm("rdi", 1); c.mov_imm("rsi", 24); c.call("calloc")
    c.pop("rdx"); c.pop("rcx"); c.pop("rdi")
    c.alu_imm("add", "rsp", 8)
    c.test("rax", "rax"); c.jcc("e", "failed")
    c.store("rax", 0, "rcx"); c.store("rax", 8, "rdx"); c.store("rax", 16, "rdi")
    c.mov_imm("rcx", 0); c.mov_imm("rdx", 0); c.mov_imm("r8", 1); c.jmp("done")
    c.label("failed"); c.mov_rr("rax", "rdi"); c.mov_imm("r8", 0)
    c.label("done")
    return c.finalize()


def chain_pop_data():
    c = DataCode()
    c.test("rdi", "rdi"); c.jcc("e", "empty")
    c.load("rax", "rdi", 16); c.push("rax")
    c.load("rcx", "rdi", 0); c.push("rcx")
    c.load("rdx", "rdi", 8); c.push("rdx")
    c.alu_imm("sub", "rsp", 8); c.call("free"); c.alu_imm("add", "rsp", 8)
    c.pop("rdx"); c.pop("rcx"); c.pop("rax")
    c.mov_imm("r8", 1); c.jmp("done")
    c.label("empty")
    for reg in ("rax", "rcx", "rdx", "r8"):
        c.mov_imm(reg, 0)
    c.label("done")
    return c.finalize()


def chain_drop_data():
    # A callable internal helper, unlike the other inline fragments. Entry
    # RSP is 8 mod 16; push rbp and a 16-byte frame align every libc call.
    c = DataCode()
    c.push("rbp"); c.mov_rr("rbp", "rsp"); c.alu_imm("sub", "rsp", 16)
    c.store("rbp", -8, "rdi")
    c.label("loop")
    c.load("rdx", "rbp", -8); c.test("rdx", "rdx"); c.jcc("e", "done")
    c.load("rax", "rdx", 16); c.store("rbp", -16, "rax")
    c.load("rdi", "rdx", 0); c.test("rdi", "rdi"); c.jcc("e", "node")
    c.call("free")
    c.label("node")
    c.load("rdi", "rbp", -8); c.call("free")
    c.load("rax", "rbp", -16); c.store("rbp", -8, "rax")
    c.jmp("loop")
    c.label("done"); c.leave(); c.ret()
    return c.finalize()


def chain_head_data():
    c = DataCode()
    c.test("rax", "rax"); c.jcc("ne", "present"); c.ud2()
    c.label("present")
    c.load("rdx", "rax", 8); c.load("rax", "rax", 0)
    return c.finalize()


def chain_is_empty_data():
    c = DataCode()
    c.test("rax", "rax"); c.emit(bytes.fromhex("0f94c00fb6c0"))
    return c.finalize()


def chain_fragment_data(name, data, relocations):
    lines = [f"def chain_bytes_{name}(o:mutbuf, w:mutbuf) -> u64:"]

    def emit(raw):
        for pos in range(0, len(raw), 8):
            part = raw[pos:pos + 8]
            lines.append(f"    emit_bytes(o, w, {int.from_bytes(part, 'little')}, {len(part)})")

    cursor = 0
    for row in relocations:
        at = row["offset"]
        if (row["symbol"] not in {"calloc", "free"} or row["type"] != 4 or row["addend"] != -4
                or data[at - 1:at + 4] != b"\xe8\0\0\0\0" or at - 1 < cursor):
            raise AssertionError("unreviewed chain allocator relocation")
        emit(data[cursor:at - 1])
        lines.append("    owned_import(o, w, " + str({"calloc": 0, "free": 1}[row["symbol"]]) + ")")
        cursor = at + 4
    emit(data[cursor:])
    lines.append("    return 0\n")
    return "\n".join(lines)


def reserved_source_data():
    text = "def reserved_function(s:readbuf, begin:u64, size:u64) -> u64:\n"
    for name in ("abort", "calloc", "malloc", "free", "memcpy", "memmove", "memset"):
        packed = int.from_bytes(name.encode(), "little")
        text += f"    if match(s, begin, size, {len(name)}, {packed}, 0, 0, 0) == 1:\n        return 1\n"
    return text + "    return 0\n"


def export_hooks_data():
    lines=['def export_loader_hook(s:readbuf, begin:u64, size:u64) -> u64:']
    for name in ('abort','calloc','malloc','free','memset','memcpy','memmove','_init','_fini','__gmon_start__','__cxa_finalize','__dso_handle',
                 '_ITM_registerTMCloneTable','_ITM_deregisterTMCloneTable'):
        data=name.encode()
        words=[int.from_bytes(data[i:i+8],'little') for i in range(0,32,8)]
        lines.append(f'    if match(s, begin, size, {len(data)}, '+', '.join(map(str,words))+') == 1:')
        lines.append('        return 1')
    return '\n'.join(lines)+'\n    return 0\n'


def cli_bytes_data(hexadecimal):
    data = bytes.fromhex(hexadecimal)
    return "".join("    emit_bytes(o, w, " + str(int.from_bytes(data[i:i + 8], "little"))
                   + ", " + str(len(data[i:i + 8])) + ")\n" for i in range(0, len(data), 8))


def cli_header_data():
    identity = b"\x7fELF\x02\x01\x01" + bytes(9)
    header = identity + struct.pack("<HHIQQQIHHHHHH", 2, 62, 1,
        0x400000 + 176, 64, 0, 0, 64, 56, 2, 0, 0, 0)
    load = struct.pack("<IIQQQQQQ", 1, 5, 0, 0x400000, 0x400000, 0, 0, 4096)
    stack = struct.pack("<IIQQQQQQ", 0x6474e551, 6, 0, 0, 0, 0, 0, 16)
    assert len(header + load + stack) == 176
    return cli_bytes_data((header + load + stack).hex())


def keyword_source_data(words):
    lines = ['def keyword(s:readbuf, begin:u64, size:u64) -> u64:',
             '    if size > 32:', '        return 0',
             '    a = 0', '    b = 0', '    c = 0', '    d = 0', '    i = 0', '    value = 0',
             '    while i < size:', '        value = byte(s, begin + i)',
             '        if i < 8:', '            a = a | (value << (i * 8))',
             '        else:', '            if i < 16:', '                b = b | (value << ((i - 8) * 8))',
             '            else:', '                if i < 24:', '                    c = c | (value << ((i - 16) * 8))',
             '                else:', '                    d = d | (value << ((i - 24) * 8))',
             '        i = i + 1', '    result = 0']
    buckets = {}
    for word, token in words.items():
        raw = word.encode('ascii')
        if not 0 < len(raw) <= 32 or b'\0' in raw:
            raise ValueError('keyword must be nonempty ASCII without NUL, at most 32 bytes')
        padded = raw.ljust(32, b'\0')
        chunks = [int.from_bytes(padded[i:i+8], 'little') for i in range(0, 32, 8)]
        # A successful length equality means the packing loop never wrote any
        # chunk starting beyond that length. Those chunks are zero by their
        # initialization, including for NUL-containing input. Comparing them
        # again for every keyword adds no admission condition. All occupied
        # chunks (including partial final chunks) still compare their full word.
        occupied = (len(raw) + 7) // 8
        condition = ' and '.join(f'{name} == {value}' for name,value in zip('abcd'[:occupied],chunks[:occupied]))
        buckets.setdefault(len(raw), []).append((condition, token))
    # One length branch per bucket, not per keyword. Full occupied packed
    # words still compare; no hash, prefix, padding or source dispatch.
    for size, entries in sorted(buckets.items()):
        lines.append(f'    if size == {size}:')
        for condition, token in entries:
            lines.append(f'        result = choose({condition}, {token}, result)')
        lines.append('        return result')
    lines.append('    return result')
    return '\n'.join(lines) + '\n'


def effect_source_data(words, source_literal, operation_effects):
    """Append a compact, explicit nibble lookup without increasing workspace."""
    start, stop = words["const"], words["chain.head_mut"]
    if not set(operation_effects) <= words.keys():
        raise AssertionError("effect inventory has an unknown native keyword")
    masks = {words[name]: mask for name, mask in operation_effects.items()}
    lines = ["def instruction_effects(op:u64) -> u64:"]
    for first in range(start, stop + 1, 16):
        last = min(first + 15, stop)
        packed = sum(masks.get(token, 0) << (4 * (token - first))
                     for token in range(first, last + 1))
        lines += [f"    if op >= {first} and op <= {last}:",
                  f"        return ({packed} >> ((op - {first}) * 4)) & 15"]
    lines.append("    return 0")
    return source_literal + "\n" + "\n".join(lines) + "\n"


def source_program_data(source, words, constants):
    VBASE = constants['VBASE']
    CAPBASE = constants['CAPBASE']
    # The scanner shortcut excludes only these exact first two ASCII bytes.
    # Fail authoring if future keywords would make that exclusion unsound.
    for word in words:
        if len(word) >= 2 and word[0] in 'vfb' and '0' <= word[1] <= '9':
            raise ValueError('numeric identifier prefix conflicts with keyword: ' + word)
    text = source.replace('KEYWORD_FUNCTION', keyword_source_data(words))
    for k,v in words.items(): text = text.replace('@'+k+'@', str(v))
    for key in ['FBASE','FSTRIDE','BBASE','BSTRIDE','VBASE','ARGS','FIXBASE','CBASE','CSTATE','CAPBASE','KBASE','CAPTMP','QBASE','ORIGINBASE','BLOCKORIGIN',
                'MAX_INSTRUCTIONS', 'MAX_CORE_NODES', 'MAX_RELOCATIONS']:
        text = text.replace(key, str(constants[key]))
    # These private header words are cleared in full before each semantic
    # pass. Their only writes are quote0/1, phase0..2, function counts0..128,
    # function ordinal0..127 and output profile0..2. Higher bytes remain zero.
    # Use byte accesses for those internal state fields without narrowing any
    # input, public scalar value, counter, table extent or generic get/put ABI.
    for at in (32, 48, 64, 72, 232):
        text = text.replace(f'get(w, {at})', f'byte(w, {at})')
        text = text.replace(f'put(w, {at},', f'store(w, {at},')
    # Private cursors/kinds/errors, output offsets and bounded Core counters.
    # Source positions are bounded by the <=1MiB input; token kinds/errors are
    # a closed inventory, blocks/SSA/arguments/relocations/nodes have the above
    # fixed admission limits. Output positions count only fixed templates for
    # <=8192 instructions/1536 blocks/128 functions, never user-sized emission.
    # Full header clearing leaves these words' high four bytes zero every pass.
    # Do not narrow numeric token payloads (word16), arbitrary SSA constants,
    # table entries, public values or the generic get/put helper semantics.
    for at in (0, 8, 24, 40, 56, 80, 88, 96, 104, 112, 120, 136, 224, 240, 248):
        text = text.replace(f'get(w, {at})', f'state_get32(w, {at})')
        text = text.replace(f'put(w, {at},', f'state_put32(w, {at},')
    # Additional PRIVATE reads only; retain each original full-word write.
    # 264/360/432 are boolean flags. No additional state_get32 offsets,
    # public arguments or generic word helpers are narrowed.
    for at in (264, 360, 432):
        text = text.replace(f'get(w, {at})', f'byte(w, {at})')
    # VBASE is fully cleared before use, then define writes only types 1..16
    # and full-width block+1 <=1536. Capability live words are initialized by define and
    # thereafter written only 0/1. Reads still occur at the same CFG point;
    # all original name/type/owner/provenance checks and writes remain.
    text = re.sub(rf'get\(w, {VBASE} \+ ([A-Za-z_][A-Za-z_0-9]*) \* 16\)',
                  rf'byte(w, {VBASE} + \1 * 16)', text)
    text = re.sub(rf'get\(w, {CAPBASE} \+ ([A-Za-z_][A-Za-z_0-9]*) \* 24 \+ 16\)',
                  rf'byte(w, {CAPBASE} + \1 * 24 + 16)', text)
    return text


class Builder:
    def __init__(self, node, names, signatures, total_calls=frozenset()):
        self.node,self.names,self.signatures = node,names,signatures
        self.total_calls = frozenset(total_calls)
        self.block_constants = {}
        self.block_scalar_values = {}
        self.serial=0; self.blocks=[]; self.env={}; self.block=None
        self.returns=node.returns.id
        params=[]
        for a in node.args.args:
            v=self.value(a.annotation.id); self.env[a.arg]=v; params.append(v)
        self.params=params
        self.block={'id':'b0','params':[self.param(v) for v in params],'ops':[]}
        self.blocks.append(self.block)

    def value(self,t):
        v=(f'v{self.serial}',t); self.serial+=1; return v
    def param(self,v): return {'name':v[0],'type':v[1]}
    def op(self,op,args,t=None,**attrs):
        # Immutable SSA operands make repeated, total scalar expressions in
        # this same block identical. Do not cache reads, calls, allocation,
        # resource operations, checked arithmetic/shifts or any other trap.
        # No value is shared across blocks or across authoring invocations.
        total = {'int.add.wrap', 'int.sub.wrap', 'int.mul.wrap', 'bit.and',
                 'bit.or', 'bit.xor', 'bit.not', 'bool.and', 'bool.or',
                 'bool.not', 'compare.eq', 'compare.ne', 'compare.lt',
                 'compare.le', 'compare.gt', 'compare.ge', 'select'}
        reusable = (t in TYPES and t not in {'readbuf','mutbuf','buffer','chain'}
                    and (op in total or (op == 'int.cast' and attrs == {'mode':'wrap'})))
        if reusable:
            cache = self.block_scalar_values.setdefault(self.block['id'], {})
            key = (op, t, tuple(args), tuple(sorted(attrs.items())))
            if key in cache:
                return cache[key]
        out=[] if t is None else [self.value(t)]
        self.block['ops'].append({'op':op,'args':[a[0] for a in args],'out':[self.param(x) for x in out],'attrs':attrs})
        if reusable:
            cache[key] = out[0]
        return out[0] if out else None
    def c(self,v,t='u64'):
        # Constants are total and immutable. Share only inside this exact SSA
        # block: no cross-block dominance assumption or operation elimination.
        cache = self.block_constants.setdefault(self.block['id'], {})
        key = (t, type(v), v)
        if key not in cache:
            cache[key] = self.op('const', [], t, value=v)
        return cache[key]
    def cast(self,x,t): return x if x[1]==t else self.op('int.cast',[x],t,mode='wrap')
    def fresh(self,env):
        new={k:self.value(v[1]) for k,v in env.items()}
        b={'id':'b'+str(len(self.blocks)),'params':[self.param(v) for v in new.values()],'ops':[]}
        self.blocks.append(b)
        return b,new
    def edge(self,b,env): return {'target':b['id'],'args':[env[k][0] for k in self.env_template(b)]}
    def env_template(self,b):
        return self.block_env_keys[b['id']]
    def jump(self,b,env,keys): self.block['term']={'op':'jump','target':b['id'],'args':[env[k][0] for k in keys]}
    def total_scalar_expression(self, e):
        # Only expressions with no unproven calls, reads, checked shifts or other
        # possible effects can replace short-circuit branches with bool ops.
        if isinstance(e, (ast.Name, ast.Constant)):
            return True
        if isinstance(e, ast.Compare):
            return (len(e.ops) == 1 and self.total_scalar_expression(e.left)
                    and self.total_scalar_expression(e.comparators[0]))
        if isinstance(e, ast.BinOp):
            return (isinstance(e.op, (ast.Add, ast.Sub, ast.Mult, ast.BitAnd, ast.BitOr, ast.BitXor))
                    and self.total_scalar_expression(e.left)
                    and self.total_scalar_expression(e.right))
        if isinstance(e, ast.BoolOp):
            return all(self.total_scalar_expression(v) for v in e.values)
        if isinstance(e, ast.Call):
            return (isinstance(e.func, ast.Name) and e.func.id in self.total_calls
                    and not e.keywords and all(self.total_scalar_expression(v) for v in e.args))
        return False
    def expr(self,e):
        if isinstance(e,ast.Name): return self.env[e.id]
        if isinstance(e,ast.Constant): return self.c(e.value,'bool' if type(e.value) is bool else 'u64')
        if isinstance(e,ast.BinOp):
            x,y=self.expr(e.left),self.expr(e.right)
            op={ast.Add:'int.add.wrap',ast.Sub:'int.sub.wrap',ast.Mult:'int.mul.wrap',ast.BitAnd:'bit.and',ast.BitOr:'bit.or',ast.BitXor:'bit.xor',ast.LShift:'int.shl.checked',ast.RShift:'int.shr.checked'}[type(e.op)]
            return self.op(op,[x,y],x[1])
        if isinstance(e,ast.Compare):
            assert len(e.ops)==1
            x,y=self.expr(e.left),self.expr(e.comparators[0])
            op={ast.Eq:'eq',ast.NotEq:'ne',ast.Lt:'lt',ast.LtE:'le',ast.Gt:'gt',ast.GtE:'ge'}[type(e.ops[0])]
            return self.op('compare.'+op,[x,y],'bool')
        if isinstance(e,ast.BoolOp):
            if self.total_scalar_expression(e):
                val = self.expr(e.values[0])
                for other in e.values[1:]:
                    val = self.op('bool.and' if isinstance(e.op, ast.And) else 'bool.or',
                                  [val, self.expr(other)], 'bool')
                return val
            # Short circuit is essential for byte-at-end guards.
            val=self.expr(e.values[0])
            for tail in e.values[1:]:
                original=dict(self.env); key='shortcircuit'+str(self.serial)
                original[key]=val
                keys=list(original)
                calc,cen=self.fresh(original); done,denv=self.fresh(original)
                # The short-circuit arm already has the exact result and
                # environment expected by done. Route that edge directly to
                # the join; an empty forwarding block adds no semantics.
                evaluate={'target':calc['id'],'args':[x[0] for x in original.values()]}
                retain={'target':done['id'],'args':[x[0] for x in original.values()]}
                self.block['term']={'op':'branch','cond':val[0],
                    'then':evaluate if isinstance(e.op,ast.And) else retain,
                    'else':retain if isinstance(e.op,ast.And) else evaluate}
                self.block,self.env=calc,cen; self.env[key]=self.expr(tail); self.jump(done,self.env,keys)
                self.block,self.env=done,denv; val=self.env.pop(key)
            return val
        if isinstance(e,ast.Call):
            name=e.func.id; args=[self.expr(x) for x in e.args]
            if name=='length': return self.cast(self.op('buffer.len',args,'usize'),'u64')
            if name=='byte': return self.cast(self.op('buffer.load',[args[0],self.cast(args[1],'usize')],'u8'),'u64')
            if name=='store': return self.op('buffer.store',[args[0],self.cast(args[1],'usize'),self.cast(args[2],'u8')])
            if name=='fill_range': return self.op('buffer.fill_range',[args[0],self.cast(args[1],'usize'),self.cast(args[2],'usize'),self.cast(args[3],'u8')])
            if name=='choose':
                assert len(args)==3 and args[0][1]=='bool' and args[1][1]==args[2][1]
                return self.op('select',args,args[1][1])
            sig=self.signatures[name]
            assert len(args)==len(sig[0]),name
            converted=[self.cast(a,t) if a[1]!=t else a for a,t in zip(args,sig[0])]
            return self.op('call',converted,sig[1],function=self.names[name])
        raise ValueError(ast.dump(e))

    def statements(self, statements):
        for index, s in enumerate(statements):
            if 'term' in self.block: break
            if isinstance(s,ast.Assign):
                assert len(s.targets)==1 and isinstance(s.targets[0],ast.Name)
                self.env[s.targets[0].id]=self.expr(s.value)
            elif isinstance(s,ast.Expr): self.expr(s.value)
            elif isinstance(s,ast.Return):
                val=self.cast(self.expr(s.value),self.returns)
                self.block['term']={'op':'ret','values':[val[0]]}
            elif isinstance(s,ast.If):
                # Only total scalar arm expressions may be evaluated eagerly.
                # Conditions retain ordinary short-circuit lowering. Never
                # speculate an unproven call, memory access or checked shift.
                arm = s.body[0] if len(s.body) == 1 else None
                other = s.orelse[0] if len(s.orelse) == 1 else None
                # Share only this exact conditional *effect*, not its
                # condition or a potentially effectful argument evaluation.
                # The helper branches before calling the original fail;
                # unlike predication, a false guard performs no workspace I/O.
                call = arm.value if isinstance(arm, ast.Expr) else None
                if (not s.orelse and self.node.name != 'guard_failure'
                        and 'guard_failure' in self.names
                        and self.signatures.get('guard_failure') == (['bool', 'mutbuf', 'u64'], 'u64')
                        and isinstance(call, ast.Call) and isinstance(call.func, ast.Name)
                        and call.func.id == 'fail' and not call.keywords and len(call.args) == 2
                        and isinstance(call.args[0], ast.Name)
                        and self.env[call.args[0].id][1] == 'mutbuf'
                        and isinstance(call.args[1], ast.Constant) and type(call.args[1].value) is int
                        and 0 <= call.args[1].value < (1 << 64)):
                    condition = self.expr(s.test)
                    assert condition[1] == 'bool'
                    self.op('call', [condition, self.expr(call.args[0]), self.expr(call.args[1])],
                            'u64', function=self.names['guard_failure'])
                    continue
                if (isinstance(arm, ast.Assign) and len(arm.targets) == 1
                        and isinstance(arm.targets[0], ast.Name)
                        and arm.targets[0].id in self.env
                        and self.total_scalar_expression(arm.value)
                        and (not s.orelse or isinstance(other, ast.Assign)
                             and len(other.targets) == 1 and isinstance(other.targets[0], ast.Name)
                             and other.targets[0].id == arm.targets[0].id
                             and self.total_scalar_expression(other.value))):
                    target = arm.targets[0].id
                    condition = self.expr(s.test)
                    before = self.env[target]
                    yes = self.expr(arm.value)
                    no = self.expr(other.value) if other is not None else before
                    assert yes[1] == no[1] == before[1]
                    self.env[target] = self.op('select', [condition, yes, no], before[1])
                    continue
                fallback = other
                if not s.orelse and index + 1 < len(statements):
                    fallback = statements[index + 1]
                if (isinstance(arm, ast.Return) and isinstance(fallback, ast.Return)
                        and self.total_scalar_expression(arm.value)
                        and self.total_scalar_expression(fallback.value)):
                    condition = self.expr(s.test)
                    yes = self.cast(self.expr(arm.value), self.returns)
                    no = self.cast(self.expr(fallback.value), self.returns)
                    self.block['term'] = {'op': 'ret', 'values': [self.op('select', [condition, yes, no], self.returns)[0]]}
                    continue
                cond=self.expr(s.test); base=dict(self.env); keys=list(base)
                yes,ye=self.fresh(base); no,ne=self.fresh(base)
                self.block['term']={'op':'branch','cond':cond[0],'then':{'target':yes['id'],'args':[v[0] for v in base.values()]},'else':{'target':no['id'],'args':[v[0] for v in base.values()]}}
                self.block,self.env=yes,ye; self.statements(s.body); yb,yend=self.block,dict(self.env)
                self.block,self.env=no,ne; self.statements(s.orelse); nb,nend=self.block,dict(self.env)
                live=[(b,e) for b,e in [(yb,yend),(nb,nend)] if 'term' not in b]
                if not live:
                    self.block,self.env=yb,yend; continue
                if len(live) == 1:
                    # Only one branch reaches the following statement. Its
                    # actual environment already is the join; a fresh block
                    # would add only an unconditional parallel identity move.
                    self.block,self.env=live[0]; continue
                # Variables introduced on only one path cannot escape that path.
                common=[k for k in live[0][1] if all(k in e for b,e in live)]
                merged={k:live[0][1][k] for k in common}
                done,de=self.fresh(merged)
                for b,e in live:
                    self.block,self.env=b,e; self.jump(done,e,common)
                self.block,self.env=done,de
            elif isinstance(s,ast.While):
                base=dict(self.env); keys=list(base)
                entry,ee=self.fresh(base); self.jump(entry,self.env,keys)
                self.block,self.env=entry,ee
                cond=self.expr(s.test); head=self.block; he=dict(self.env)
                body,be=self.fresh(he); done,de=self.fresh(he)
                head['term']={'op':'branch','cond':cond[0],'then':{'target':body['id'],'args':[v[0] for v in he.values()]},'else':{'target':done['id'],'args':[v[0] for v in he.values()]}}
                self.block,self.env=body,be; self.statements(s.body)
                if 'term' not in self.block: self.jump(entry,self.env,keys)
                self.block,self.env=done,de
            else: raise ValueError(ast.dump(s))


def total_scalar_functions(nodes):
    """Infer a closed, acyclic set of finite scalar-only authoring functions.

    No memory, loops, checked arithmetic/shifts, imports or recursive calls can
    enter this set. Membership is derived from the actual AST, not a trusted
    function name. It authorizes eager evaluation only, never removes a call.
    """
    total = set()
    scalar = set(TYPES) - {"readbuf", "mutbuf", "buffer", "chain"}
    def statements(builder, body):
        for statement in body:
            if isinstance(statement, ast.Return):
                if not builder.total_scalar_expression(statement.value):
                    return False
            elif isinstance(statement, ast.Assign):
                if (len(statement.targets) != 1 or not isinstance(statement.targets[0], ast.Name)
                        or not builder.total_scalar_expression(statement.value)):
                    return False
            elif isinstance(statement, ast.If):
                if (not builder.total_scalar_expression(statement.test)
                        or not statements(builder, statement.body)
                        or not statements(builder, statement.orelse)):
                    return False
            else:
                return False
        return True
    while True:
        previous = set(total)
        for node in nodes:
            if (not isinstance(node, ast.FunctionDef) or not isinstance(node.returns, ast.Name)
                    or node.returns.id not in scalar or node.decorator_list
                    or node.args.defaults or node.args.kw_defaults or node.args.vararg or node.args.kwarg
                    or node.args.kwonlyargs or node.args.posonlyargs
                    or any(not isinstance(arg.annotation, ast.Name) or arg.annotation.id not in scalar
                           for arg in node.args.args)):
                continue
            builder = Builder(node, {}, {}, previous)
            if statements(builder, node.body):
                total.add(node.name)
        if total == previous:
            return frozenset(total)


def compact_data_cfg(document):
    """Compose parameter-only forwarding edges in the authoring output.

    This is not an optimization of programs supplied to the native compiler.
    This data-only transform grants no Core verification. Entry parameters, resource
    parameters, operations, branch conditions and empty forwarding cycles are
    retained. Unobserved scalar-only edge parameters are pruned by a backwards
    fixed point; parallel arguments are substituted simultaneously, never as
    sequential assignments. VM step counts are not an equivalence claim.
    """
    result = deepcopy(document)
    for function in result['functions']:
        def edges(block):
            term = block['term']
            return ([term] if term['op'] == 'jump' else
                    [term['then'], term['else']] if term['op'] == 'branch' else [])

        blocks = {b['id']: b for b in function['blocks']}
        # Operations are NOT dead-code eliminated: every argument of every
        # operation is a root, including checked/trapping and effectful ops.
        # Keep ALL resource and entry parameters, even if syntactically unused.
        scalar = set(TYPES) - {'readbuf', 'mutbuf', 'buffer', 'chain'}
        live = set()
        for block in function['blocks']:
            used = {arg for op in block['ops'] for arg in op['args']}
            term = block['term']
            used.update(term['values'] if term['op'] == 'ret' else
                        [term['cond']] if term['op'] == 'branch' else [])
            for param in block['params']:
                typ = param['type']
                if (block['id'] == function['entry'] or not isinstance(typ, str)
                        or typ not in scalar or param['name'] in used):
                    live.add((block['id'], param['name']))
        while True:
            previous = set(live)
            for block in function['blocks']:
                params = {p['name'] for p in block['params']}
                for edge in edges(block):
                    for actual, formal in zip(edge['args'], blocks[edge['target']]['params'], strict=True):
                        if (edge['target'], formal['name']) in live and actual in params:
                            live.add((block['id'], actual))
            if live == previous:
                break
        keep = {b['id']: [i for i, p in enumerate(b['params']) if (b['id'], p['name']) in live]
                for b in function['blocks']}
        for block in function['blocks']:
            for edge in edges(block):
                edge['args'] = [edge['args'][i] for i in keep[edge['target']]]
            block['params'] = [block['params'][i] for i in keep[block['id']]]
        while True:
            candidates = {block['id']: block for block in function['blocks']
                if block['id'] != function['entry'] and not block['ops']
                and block['term']['op'] == 'jump'
                and block['term']['target'] != block['id']
                and set(block['term']['args']) <= {p['name'] for p in block['params']}}
            selected = None
            for name, block in candidates.items():
                seen = {name}
                target = block['term']['target']
                while target in candidates and target not in seen:
                    seen.add(target)
                    target = candidates[target]['term']['target']
                if target not in seen:
                    selected = block
                    break
            if selected is None:
                break
            names = [p['name'] for p in selected['params']]
            for block in function['blocks']:
                for edge in edges(block):
                    if edge['target'] == selected['id']:
                        actual = dict(zip(names, edge['args'], strict=True))
                        edge['args'] = [actual[name] for name in selected['term']['args']]
                        edge['target'] = selected['term']['target']
            function['blocks'] = [b for b in function['blocks'] if b is not selected]
    return result


def _source_function_names(nodes):
    """Number the actual authoring definitions without lowering their bodies."""
    assert nodes[0].name == 'compile'
    return {node.name: 'f' + str(index) for index, node in enumerate(nodes)}


def construct_document(authoring):
    nodes=bounded_outer_tree(authoring, 'constructed-authoring').body
    # Source order deliberately contains backward direct calls. The HIA
    # compiler's call-graph checker, not author-time topological numbering,
    # admits its non-self DAG and checked direct tail self calls. General
    # recursive cycles remain outside the native fixed profile.
    ordered=nodes
    names = _source_function_names(ordered)
    sigs={n.name:([a.annotation.id for a in n.args.args],n.returns.id) for n in ordered}
    total_calls = total_scalar_functions(ordered)
    functions=[]
    for n in ordered:
        b=Builder(n,names,sigs,total_calls)
        b.statements(n.body)
        functions.append({'name':names[n.name],'params':[b.param(x) for x in b.params],'returns':[b.returns], 'effects':['read','write','trap'],'entry':'b0','blocks':b.blocks})
    doc = {'schema':'hepta.hia.program.v8','module':'selfhost','functions':functions}
    return compact_data_cfg(doc), names


def _render_parameters(parameters):
    return ",".join(p["name"] + ":" + p["type"] for p in parameters)


def render_construction_data(data: dict) -> str:
    """Spell a construction document without claiming it is valid Core.

    The input remains owned by the caller and is only read. This helper grants
    no VerifiedProgram or execution authority and performs no admission. The
    public renderer below still fully verifies both the input and round trip.
    """
    lines = [f'{WIRE_HEADER} {data["schema"]} {data["module"]}']
    if "exports" in data:
        lines.append("exports(" + ",".join(data["exports"]) + ")")
    for function in data["functions"]:
        lines.append(f'fn {function["name"]}({_render_parameters(function["params"])}) -> '
                     f'({",".join(function["returns"])}) effects({",".join(function["effects"])}) '
                     f'entry({function["entry"]})')
        if "return_loans" in function:
            lines[-1] += " return_loans(" + json.dumps(function["return_loans"], separators=(",", ":")) + ")"
        for block in function["blocks"]:
            lines.append(f'block {block["id"]}({_render_parameters(block["params"])})')
            for instruction in block["ops"]:
                outputs = _render_parameters(instruction["out"]) or "_"
                text = f'  {outputs} = {instruction["op"]}({",".join(instruction["args"])})'
                if instruction["attrs"]:
                    text += " " + json.dumps(instruction["attrs"], sort_keys=True, separators=(",", ":"),
                                             ensure_ascii=False, allow_nan=False)
                lines.append(text)
            term = block["term"]
            if term["op"] == "ret":
                text = "ret(" + ",".join(term["values"]) + ")"
            elif term["op"] == "jump":
                text = f'jump {term["target"]}({",".join(term["args"])})'
            elif term["op"] == "branch":
                left, right = term["then"], term["else"]
                text = (f'branch {term["cond"]} {left["target"]}({",".join(left["args"])}) '
                        f'{right["target"]}({",".join(right["args"])})')
            else:
                text = "trap " + term["code"]
            lines.append("  " + text)
        lines.append("end")
    return "\n".join(lines) + "\n"


def extend_msr_data(source, replace_once):
    source = replace_once(source, "def instruction_effects(op:u64) -> u64:",
        """def instruction_effects(op:u64) -> u64:
    if op == @x86.msr.read@ or op == @x86.msr.write@:
        return 24""")
    # Preserve the large instruction function's SSA budget. The adjacent
    # opcode interval is dispatched through the existing MMIO helper.
    source = replace_once(source,
        "    if op == @x86.mmio.read32@ or op == @x86.mmio.write32@:",
        "    if op >= @x86.mmio.read32@ and op <= @x86.msr.write@:")
    signature = ("def mmio_instruction(s:readbuf, o:mutbuf, w:mutbuf, op:u64, n:u64, "
                 "at:u64, t:u64, v:u64, bt:u64, a:u64, b:u64) -> u64:")
    source = replace_once(source, signature, signature + """
    if op == @x86.msr.read@ or op == @x86.msr.write@:
        return msr_instruction(s, o, w, op, n, at, t, v, bt, a, b)""")
    return source + """
def msr_instruction(s:readbuf, o:mutbuf, w:mutbuf, op:u64, n:u64, at:u64, t:u64, v:u64, bt:u64, a:u64, b:u64) -> u64:
    if get(w, 200) != 1 or at != 3:
        return fail(w, 65)
    if op == @x86.msr.read@:
        if n != 1 or t != 1 or get(w, 288) != 1:
            return fail(w, 65)
        define(w, v, t)
    else:
        if n != 2 or bt != 1 or t != 0 or get(w, 288) != 0:
            return fail(w, 65)
    expect(s, w, 10)
    if get(w, 40) != 0:
        return 0
    # ECX selects a u32 MSR; RDMSR returns EDX:EAX and WRMSR consumes it.
    # privilege/trap is not authorization of the selector.
    load_var(o, w, 1, a, 0)
    if op == @x86.msr.read@:
        emit_bytes(o, w, 36158277431823, 6)
        emit_bytes(o, w, 13633864, 3)
        store_var(o, w, v, 0)
    else:
        load_var(o, w, 0, b, 0)
        emit_bytes(o, w, 9265315125037384, 7)
        emit_bytes(o, w, 12303, 2)
    return 0
"""


def extend_idtr_data(source, replace_once):
    source = replace_once(source, "def instruction_effects(op:u64) -> u64:",
        """def instruction_effects(op:u64) -> u64:
    if op == @x86.idtr.load@:
        return 26
    if op == @x86.idtr.store@:
        return 28""")
    source = replace_once(source,
        "    if op >= @x86.mmio.read32@ and op <= @x86.msr.write@:",
        "    if op >= @x86.mmio.read32@ and op <= @x86.idtr.store@:")
    signature = ("def mmio_instruction(s:readbuf, o:mutbuf, w:mutbuf, op:u64, n:u64, "
                 "at:u64, t:u64, v:u64, bt:u64, a:u64, b:u64) -> u64:")
    source = replace_once(source, signature, signature + """
    if op == @x86.idtr.load@ or op == @x86.idtr.store@:
        return idtr_instruction(s, o, w, op, n, at, t, a)""")
    return source + """
def idtr_instruction(s:readbuf, o:mutbuf, w:mutbuf, op:u64, n:u64, at:u64, t:u64, a:u64) -> u64:
    if get(w, 200) != 1 or n != 1 or at != 1 or t != 0 or get(w, 288) != 0:
        return fail(w, 65)
    expect(s, w, 10)
    if get(w, 40) != 0:
        return 0
    # A 16-byte-aligned 10-byte pseudo-descriptor cannot cross a 4KiB page.
    # Mapping, authority, hardware state, and the descriptor's contents
    # are not proven by this numeric check.
    load_var(o, w, 2, a, 0)
    emit_bytes(o, w, 3112727955358454, 7)
    if op == @x86.idtr.load@:
        emit_bytes(o, w, 1704207, 3)
    else:
        emit_bytes(o, w, 655631, 3)
    return 0
"""


def extend_iretq_data(source, replace_once):
    source = replace_once(source, "def instruction_effects(op:u64) -> u64:",
        """def instruction_effects(op:u64) -> u64:
    if op == @x86.irq.iretq_user@:
        return 24""")
    source = replace_once(source,
        "    if op >= @x86.mmio.read32@ and op <= @x86.idtr.store@:",
        "    if op >= @x86.mmio.read32@ and op <= @x86.irq.iretq_user@:")
    signature = ("def mmio_instruction(s:readbuf, o:mutbuf, w:mutbuf, op:u64, n:u64, "
                 "at:u64, t:u64, v:u64, bt:u64, a:u64, b:u64) -> u64:")
    source = replace_once(source, signature, signature + """
    if op == @x86.irq.iretq_user@:
        return iretq_user_instruction(s, o, w, n, t)""")
    # The already phase-reset profile word transitions from 1 to 2 only
    # after admission of this terminal operation. It is never a new public
    # profile. Check all global shape counters after parsing the entire input.
    source = replace_once(source,
        "        expect(s, w, 0)\n        if get(w, 64) == 0:",
        """        expect(s, w, 0)
        if get(w, 200) == 2:
            if get(w, 64) != 1 or get(w, 80) != 1 or get(w, 112) != 1 or get(w, 648) != 1:
                fail(w, 65)
        if get(w, 64) == 0:""")
    source = replace_once(source,
        "    code = get(w, 8)\n    if code < @allocation@ or code > @user@:",
        """    code = get(w, 8)
    if get(w, 200) == 2 and code != @user@:
        return fail(w, 67)
    if code < @allocation@ or code > @user@:""")
    return source + """
def iretq_user_instruction(s:readbuf, o:mutbuf, w:mutbuf, n:u64, t:u64) -> u64:
    # No other instruction, function, local resource or ordinary return
    # may share this special terminal export.
    if get(w, 200) != 1 or n != 5 or t != 0 or get(w, 288) != 0:
        return fail(w, 65)
    if get(w, 72) != 0 or get(w, 88) != 0 or get(w, 112) != 1 or get(w, 648) != 1:
        return fail(w, 65)
    if get(w, FBASE + 24) != 5 or get(w, FBASE + 184) != 0 or get(w, FBASE + 176) != 24:
        return fail(w, 65)
    i = 0
    while i < 5:
        a = get(w, ARGS + i * 8)
        if a != i:
            return fail(w, 65)
        expected = 1
        if i == 1 or i == 4:
            expected = 10
        if variable(w, a) != expected:
            return fail(w, 65)
        i = i + 1
    expect(s, w, 10)
    if get(w, 8) != @trap@:
        return fail(w, 65)
    if get(w, 40) != 0:
        return 0
    put(w, 200, 2)
    i = 0
    while i < 5:
        load_var(o, w, 0, i, 0)
        if i == 0 or i == 3:
            # Nonzero, lower-half 48-bit canonical RIP/RSP.
            emit_bytes(o, w, 3112727983719752, 7)
            emit_bytes(o, w, 803782984, 4)
            emit_bytes(o, w, 3112727966942536, 7)
        else:
            if i == 1 or i == 4:
                # Non-null GDT selector, RPL=3, TI=0.
                emit_bytes(o, w, 796858360668914534, 8)
                emit_bytes(o, w, 4365885104259, 6)
                emit_bytes(o, w, 185533044, 4)
            else:
                # Only CF/PF/AF/ZF/SF/IF/OF and mandatory bit 1.
                # Reject all other bits before constructing the frame.
                emit_bytes(o, w, 281474794826056, 6)
                emit_bytes(o, w, 185533044, 4)
                emit_bytes(o, w, 12159093637800, 6)
        i = i + 1
    i = 5
    while i > 0:
        i = i - 1
        load_var(o, w, 0, i, 0)
        emit(o, w, 80)
    emit_bytes(o, w, 53064, 2)
    # The original explicit trap terminator emits the UD2 sentinel.
    return 0
"""


def extend_tr_data(source, replace_once):
    source = replace_once(source, "def instruction_effects(op:u64) -> u64:",
        """def instruction_effects(op:u64) -> u64:
    if op == @x86.tr.load@ or op == @x86.tr.read@:
        return 24""")
    source = replace_once(source,
        "    if op >= @x86.mmio.read32@ and op <= @x86.irq.iretq_user@:",
        "    if op >= @x86.mmio.read32@ and op <= @x86.tr.read@:")
    signature = ("def mmio_instruction(s:readbuf, o:mutbuf, w:mutbuf, op:u64, n:u64, "
                 "at:u64, t:u64, v:u64, bt:u64, a:u64, b:u64) -> u64:")
    source = replace_once(source, signature, signature + """
    if op == @x86.tr.load@ or op == @x86.tr.read@:
        return tr_instruction(s, o, w, op, n, at, t, v, a)""")
    return source + """
def tr_instruction(s:readbuf, o:mutbuf, w:mutbuf, op:u64, n:u64, at:u64, t:u64, v:u64, a:u64) -> u64:
    if get(w, 200) != 1:
        return fail(w, 65)
    if op == @x86.tr.load@:
        if n != 1 or at != 10 or t != 0 or get(w, 288) != 0:
            return fail(w, 65)
    else:
        if n != 0 or t != 10 or get(w, 288) != 1:
            return fail(w, 65)
        define(w, v, t)
    expect(s, w, 10)
    if get(w, 40) != 0:
        return 0
    # LTR consumes AX and changes the real TSS descriptor busy bit.
    # STR writes AX; zero extension preserves the scalar u16 ABI.
    # Descriptor ownership, selector validity and CPU mode remain caller obligations.
    if op == @x86.tr.load@:
        load_var(o, w, 0, a, 0)
        emit_bytes(o, w, 14155791, 3)
    else:
        emit_bytes(o, w, 54244473936285542, 7)
        store_var(o, w, v, 0)
    return 0
"""


def extend_kernel_frame_data(source, replace_once):
    source = replace_once(source, "def instruction_effects(op:u64) -> u64:",
        """def instruction_effects(op:u64) -> u64:
    if op == @x86.irq.restore_kernel_frame@:
        return 26""")
    source = replace_once(source,
        "    if op >= @x86.mmio.read32@ and op <= @x86.tr.read@:",
        "    if op >= @x86.mmio.read32@ and op <= @x86.irq.restore_kernel_frame@:")
    signature = ("def mmio_instruction(s:readbuf, o:mutbuf, w:mutbuf, op:u64, n:u64, "
                 "at:u64, t:u64, v:u64, bt:u64, a:u64, b:u64) -> u64:")
    source = replace_once(source, signature, signature + """
    if op == @x86.irq.restore_kernel_frame@:
        return kernel_frame_instruction(s, o, w, n, t)""")
    # Share the already audited terminal-only parser state and final global
    # shape check from iretq_user. No new public profile.
    source += """
def kernel_frame_instruction(s:readbuf, o:mutbuf, w:mutbuf, n:u64, t:u64) -> u64:
    if get(w, 200) != 1 or n != 1 or t != 0 or get(w, 288) != 0:
        return fail(w, 65)
    if get(w, 72) != 0 or get(w, 88) != 0 or get(w, 112) != 1 or get(w, 648) != 1:
        return fail(w, 65)
    if get(w, FBASE + 24) != 1 or get(w, FBASE + 184) != 0 or get(w, FBASE + 176) != 26:
        return fail(w, 65)
    if get(w, ARGS) != 0 or variable(w, 0) != 1:
        return fail(w, 65)
    expect(s, w, 10)
    if get(w, 8) != @trap@:
        return fail(w, 65)
    if get(w, 40) != 0:
        return 0
    put(w, 200, 2)
    load_var(o, w, 0, 0, 0)
"""
    # Native instruction emitter, not host assembler or external object.
    # The explicit trap terminator emits the final UD2, as in iretq_user.
    body = FRAME_ENCODING[:-2]
    for off in range(0, len(body), 8):
        chunk = body[off:off+8]
        source += f"    emit_bytes(o, w, {int.from_bytes(chunk, 'little')}, {len(chunk)})\n"
    return source + "    return 0\n"


def extend_kernel_irq_data(source, replace_once):
    source = replace_once(source, "def instruction_effects(op:u64) -> u64:",
        """def instruction_effects(op:u64) -> u64:
    if op == @x86.irq.dispatch_kernel_frame@:
        return 30""")
    source = replace_once(source,
        "    if op >= @x86.mmio.read32@ and op <= @x86.irq.restore_kernel_frame@:",
        "    if op >= @x86.mmio.read32@ and op <= @x86.irq.dispatch_kernel_frame@:")
    signature = ("def mmio_instruction(s:readbuf, o:mutbuf, w:mutbuf, op:u64, n:u64, "
                 "at:u64, t:u64, v:u64, bt:u64, a:u64, b:u64) -> u64:")
    source = replace_once(source, signature, signature + """
    if op == @x86.irq.dispatch_kernel_frame@:
        return kernel_irq_instruction(s, w, n, t)""")
    source = replace_once(source, "        if get(w, 200) == 2:",
                          "        if get(w, 200) >= 2:")
    source = replace_once(source, "    if get(w, 200) == 2 and code != @user@:",
                          "    if get(w, 200) >= 2 and code != @user@:")
    anchor = "def export_wrapper(o:mutbuf, w:mutbuf, record:u64) -> u64:"
    source = replace_once(source, anchor, anchor + """
    if get(w, 200) == 3:
        return kernel_irq_export(o, w, record)""")
    source += """
def kernel_irq_instruction(s:readbuf, w:mutbuf, n:u64, t:u64) -> u64:
    if get(w, 200) != 1 or n != 0 or t != 0 or get(w, 288) != 0:
        return fail(w, 65)
    if get(w, 72) != 0 or get(w, 88) != 0 or get(w, 112) != 1 or get(w, 648) != 1:
        return fail(w, 65)
    if get(w, FBASE + 24) != 0 or get(w, FBASE + 184) != 0 or get(w, FBASE + 176) != 30:
        return fail(w, 65)
    expect(s, w, 10)
    if get(w, 8) != @trap@:
        return fail(w, 65)
    if get(w, 40) != 0:
        return 0
    put(w, 200, 3)
    return 0

def kernel_irq_export(o:mutbuf, w:mutbuf, record:u64) -> u64:
    put(w, record + 32, get(w, 56))
"""
    for off in range(0,len(IRQ_ENCODING),8):
        chunk=IRQ_ENCODING[off:off+8]
        source+=f"    emit_bytes(o, w, {int.from_bytes(chunk,'little')}, {len(chunk)})\n"
    return source+"    put(w, record + 40, get(w, 56) - get(w, record + 32))\n    return 0\n"


def candidate_layout():
    # Pack each global table using its actual indexing dimensions. Every
    # downstream name/origin/export table is relocated, not just the first
    # overflowed table. Keep the original per-function SSA/block limits.
    intervals = [("state", 0, 2048)]
    layout = {}
    cursor = BASE_LAYOUT["FBASE"]

    def reserve(label, size, key=None):
        nonlocal cursor
        cursor = (cursor + 15) & ~15
        base = cursor
        cursor += size
        intervals.append((label, base, cursor))
        if key is not None:
            layout[key] = base
        return base

    if reserve("functions", CANDIDATE_FUNCTIONS * BASE_LAYOUT["FSTRIDE"]) != BASE_LAYOUT["FBASE"]:
        raise ValueError("function table origin changed")
    reserve("blocks", CANDIDATE_BLOCKS * BASE_LAYOUT["BSTRIDE"], "BBASE")
    reserve("ssa", 2048 * 16, "VBASE")
    reserve("args", 1024, "ARGS")
    reserve("relocations", CANDIDATE_RELOCATIONS * RELOCATION_RECORD_BYTES, "FIXBASE")
    reserve("call_graph", CANDIDATE_FUNCTIONS ** 2, "CBASE")
    reserve("call_state", CANDIDATE_FUNCTIONS * 8, "CSTATE")
    if layout["CSTATE"] != layout["CBASE"] + CANDIDATE_FUNCTIONS ** 2:
        raise ValueError("call graph and marks are not contiguous")
    reserve("capabilities", 2048 * 24, "CAPBASE")
    reserve("kind", CANDIDATE_BLOCKS, "KBASE")
    reserve("cap_tmp", 16, "CAPTMP")
    reserve("queue", 256 * 8, "QBASE")
    reserve("origins", 2048, "ORIGINBASE")
    reserve("block_origins", CANDIDATE_BLOCKS * 16, "BLOCKORIGIN")
    names = {
        955152: reserve("value_names", 2048 * 24),
        1004304: reserve("block_names", 256 * 24),
        1010448: reserve("exports", CANDIDATE_EXPORTS * 48),
    }
    previous = 0
    for label, begin, stop in intervals:
        if begin < previous or stop <= begin or stop > CANDIDATE_WORKSPACE:
            raise ValueError(("candidate scratch overlap or overflow", label, begin, stop))
        previous = stop
    # Function count is stored in an existing private byte, not a u64.
    if not 128 < CANDIDATE_FUNCTIONS < 256:
        raise ValueError("function count exceeds private header representation")
    relocation_bound = (CANDIDATE_FUNCTIONS + CANDIDATE_INSTRUCTIONS +
                        2 * CANDIDATE_BLOCKS + CANDIDATE_EXPORTS + 2)
    if relocation_bound > CANDIDATE_RELOCATIONS:
        raise ValueError("candidate relocation capacity exceeded")
    return layout, names, intervals, relocation_bound


def replace_once(source, old, new):
    if source.count(old) != 1:
        raise ValueError("authoring anchor not unique: " + old)
    return source.replace(old, new, 1)


def construct_kernel_authoring(base_source, words_in, constants_in):
    words = dict(words_in)
    for word in (PROFILE, "privilege", "atomic", "x86.tlb.invlpg", "x86.cr0.write", "x86.cr3.write", "x86.cr4.write", "x86.cr0.read", "x86.cr2.read", "x86.cr3.read", "x86.cr4.read", "x86.irq.disable", "x86.irq.enable", "x86.io.in8", "x86.io.out8", "x86.io.in16", "x86.io.out16", "x86.io.in32", "x86.io.out32", "x86.fence.mfence", "x86.atomic.cmpxchg64", "x86.mmio.read32", "x86.mmio.write32", *MSR_WORDS, *IDTR_WORDS, IRETQ_WORD, *TR_WORDS, KERNEL_FRAME_WORD, KERNEL_IRQ_WORD):
        if word in words:
            raise ValueError("candidate keyword already present")
        words[word] = max(words.values()) + 1
    # The sixteen experimental opcodes occupy a contiguous token interval.
    # Keep the native compiler within its audited candidate capacity.
    if [words[name] - words["x86.tlb.invlpg"] for name in
            ("x86.tlb.invlpg", "x86.cr0.write", "x86.cr3.write", "x86.cr4.write", "x86.cr0.read", "x86.cr2.read", "x86.cr3.read", "x86.cr4.read", "x86.irq.disable", "x86.irq.enable", "x86.io.in8", "x86.io.out8", "x86.io.in16", "x86.io.out16", "x86.io.in32", "x86.io.out32")] != list(range(16)):
        raise ValueError("kernel token interval changed")
    source = base_source
    layout, names, _, _ = candidate_layout()
    # Increase only scratch admission and the actual CLI workspace mapping:
    # input [0,1 MiB), output [1,2 MiB), workspace [2,4 MiB).
    source = replace_once(source, "if n < 1048576:",
                          f"if n < {CANDIDATE_WORKSPACE}:")
    mmap_old = ("31 ff be 00 00 30 00 ba 03 00 00 00 41 ba 22 00 00 00"
                " 49 c7 c0 ff ff ff ff 45 31 c9 b8 09 00 00 00 0f 05 48 3d 01 f0 ff ff")
    source = replace_once(source, cli_bytes_data(mmap_old),
                          cli_bytes_data(mmap_old.replace("be 00 00 30 00", "be 00 00 40 00")))
    call_old = ("4c 89 e7 4c 89 ee 49 8d 94 24 00 00 10 00 b9 00 00 10 00"
                " 4d 8d 84 24 00 00 20 00 41 b9 00 00 10 00 e8")
    source = replace_once(source, cli_bytes_data(call_old),
                          cli_bytes_data(call_old.replace("41 b9 00 00 10 00", "41 b9 00 00 20 00")))
    # All function admission sites and both call-graph strides change
    # together; retain independent name-length and export-count limits.
    for old, new in (
        ("f != get(w, 64) or f >= 128", f"f != get(w, 64) or f >= {CANDIDATE_FUNCTIONS}"),
        ("if f >= 128:", f"if f >= {CANDIDATE_FUNCTIONS}:"),
        ("if x >= 128:", f"if x >= {CANDIDATE_FUNCTIONS}:"),
        ("CBASE + get(w, 72) * 128 + x", f"CBASE + get(w, 72) * {CANDIDATE_FUNCTIONS} + x"),
        ("while target < 128:", f"while target < {CANDIDATE_FUNCTIONS}:"),
        ("CBASE + f * 128 + target", f"CBASE + f * {CANDIDATE_FUNCTIONS} + target"),
        ("fill_range(w, CBASE, 17408, 0)",
         f"fill_range(w, CBASE, {CANDIDATE_FUNCTIONS ** 2 + CANDIDATE_FUNCTIONS * 8}, 0)"),
    ):
        source = replace_once(source, old, new)
    # Both global block bounds and the global discovery-table clear grow.
    # The per-function 256-block name/queue admission stays unchanged.
    source = replace_once(source, "fill_range(w, KBASE, 1536, 0)",
                          f"fill_range(w, KBASE, {CANDIDATE_BLOCKS}, 0)")
    source = replace_once(source, "get(w, 80) >= 1536",
                          f"get(w, 80) >= {CANDIDATE_BLOCKS}")
    source = replace_once(source, "bid >= 1536",
                          f"bid >= {CANDIDATE_BLOCKS}")
    # The three-phase compiler proves output <= 1 MiB before emission.
    # Keep a full 64-bit target; pack the bounded offset and kind in one word.
    # Retain kind 3/4 behavior and every existing relative patch operation.
    source = replace_once(source,
        """        put(w, FIXBASE + n * 24, get(w, 56))
        put(w, FIXBASE + n * 24 + 8, kind)
        put(w, FIXBASE + n * 24 + 16, target)""",
        """        if get(w, 56) > 4294967295 or kind > 4294967295:
            return fail(w, 44)
        put(w, FIXBASE + n * 16, get(w, 56) | (kind << 32))
        put(w, FIXBASE + n * 16 + 8, target)""")
    source = replace_once(source,
        """        at = get(w, FIXBASE + i * 24)
        kind = get(w, FIXBASE + i * 24 + 8)
        target = get(w, FIXBASE + i * 24 + 16)""",
        """        at = get(w, FIXBASE + i * 16)
        kind = at >> 32
        at = at & 4294967295
        target = get(w, FIXBASE + i * 16 + 8)""")
    # External ELF relocation emission has its own reader (kind 3).
    # Keep the emitted RELA record 24 bytes; compact only private scratch.
    source = replace_once(source,
        """            if get(w, FIXBASE + i * 24 + 8) == 3:
                emit8(o, w, get(w, FIXBASE + i * 24) - 64)
                emit8(o, w, ((get(w, FIXBASE + i * 24 + 16) + symbol_base) << 32) | 4)""",
        """            if (get(w, FIXBASE + i * 16) >> 32) == 3:
                emit8(o, w, (get(w, FIXBASE + i * 16) & 4294967295) - 64)
                emit8(o, w, ((get(w, FIXBASE + i * 16 + 8) + symbol_base) << 32) | 4)""")
    if any("FIXBASE" in line and "* 24" in line for line in source.splitlines()):
        raise ValueError("unconverted relocation-table access")
    for old, new in names.items():
        if str(old) not in source:
            raise ValueError(("missing scratch table anchor", old))
        source = source.replace(str(old), str(new))
    source = replace_once(source,
        "        expect(s, w, @hepta.hia.program.v8@)",
        """        if get(w, 8) == @hepta.hia.program.kernel-tlb.v1@:
            put(w, 200, 1)
            expect(s, w, @hepta.hia.program.kernel-tlb.v1@)
        else:
            expect(s, w, @hepta.hia.program.v8@)""")
    source = replace_once(source, "        read_exports(s, w)",
        """        if get(w, 200) == 1 and get(w, 232) != 1:
            return 4294967295
        read_exports(s, w)
        if get(w, 200) == 1 and get(w, 640) != 1:
            return 4294967295""")
    source = replace_once(source,
        """        if token != @alloc@:
            if token < @read@ or token > @trap@:
                return fail(w, 65)
            flag = 2 << (token - @read@)""",
        """        if token == @privilege@ or token == @atomic@:
            if get(w, 200) != 1:
                return fail(w, 65)
            flag = 16 << (token - @privilege@)
        else:
            if token != @alloc@:
                if token < @read@ or token > @trap@:
                    return fail(w, 65)
                flag = 2 << (token - @read@)""")
    source = replace_once(source, "def instruction_effects(op:u64) -> u64:",
        """def instruction_effects(op:u64) -> u64:
    if op == @x86.fence.mfence@:
        return 32
    if op == @x86.mmio.read32@:
        return 26
    if op == @x86.mmio.write32@:
        return 28
    if op == @x86.atomic.cmpxchg64@:
        return 62
    if op >= @x86.tlb.invlpg@ and op <= @x86.io.out32@:
        return 16""")
    source = replace_once(source,
        """    if op >= @buffer.new@ and op <= @chain.head_mut@:
        owned_instruction(o, w, op, n, a, at)""",
        """    if op == @x86.mmio.read32@ or op == @x86.mmio.write32@:
        if get(w, 200) != 1 or at != 1:
            return fail(w, 65)
        if op == @x86.mmio.read32@:
            if n != 1 or t != 3 or get(w, 288) != 1:
                return fail(w, 65)
            define(w, v, t)
        else:
            if n != 2 or bt != 3 or t != 0 or get(w, 288) != 0:
                return fail(w, 65)
        expect(s, w, 10)
        if get(w, 40) != 0:
            return 0
        # Raw MMIO address: live device ownership and UC mapping remain
        # caller obligations. Exactly one aligned dword access, in emitted
        # program order. No implicit posted-write flush or DMA ordering.
        load_var(o, w, 2, a, 0)
        emit_bytes(o, w, 3112727954572022, 7)
        if op == @x86.mmio.read32@:
            emit_bytes(o, w, 651, 2)
            store_var(o, w, v, 0)
        else:
            load_var(o, w, 0, b, 0)
            emit_bytes(o, w, 649, 2)
        return 0
    if op == @x86.fence.mfence@:
        if get(w, 200) != 1 or (n | t | get(w, 288)) != 0:
            return fail(w, 65)
        expect(s, w, 10)
        if get(w, 40) != 0:
            return 0
        emit_bytes(o, w, 15773199, 3)
        return 0
    if op == @x86.atomic.cmpxchg64@:
        if get(w, 200) != 1 or n != 3 or at != 1 or bt != 1 or t != 1 or get(w, 288) != 1:
            return fail(w, 65)
        c = get(w, ARGS + 16)
        if variable(w, c) != 1:
            return fail(w, 65)
        expect(s, w, 10)
        define(w, v, t)
        if get(w, 40) != 0:
            return 0
        # Experimental raw-address operation: caller must establish mapped
        # coherent WB memory and authority. Check alignment before any access.
        # RDX=address, RAX=expected, RCX=replacement, RAX returns observed old.
        load_var(o, w, 2, a, 0)
        emit_bytes(o, w, 3112727954834166, 7)
        load_var(o, w, 0, b, 0)
        load_var(o, w, 1, c, 0)
        emit_bytes(o, w, 45920241904, 5)
        store_var(o, w, v, 0)
        return 0
    if op >= @x86.io.in8@ and op <= @x86.io.out32@:
        if get(w, 200) != 1 or at != 10:
            return fail(w, 65)
        direction = (op - @x86.io.in8@) & 1
        width = (op - @x86.io.in8@) >> 1
        if direction == 0:
            if n != 1 or t != 1 or get(w, 288) != 1:
                return fail(w, 65)
            define(w, v, t)
        else:
            # Packed scalar type codes: u8=4, u16=10, u32=3.
            if n != 2 or bt != ((932 >> (4 * width)) & 15) or t != 0 or get(w, 288) != 0:
                return fail(w, 65)
        expect(s, w, 10)
        if get(w, 40) != 0:
            return 0
        load_var(o, w, 2, a, 0)
        if direction != 0:
            load_var(o, w, 0, b, 0)
        # IN/OUT are byte, word (66 prefix), or dword (EAX). EAX writes
        # zero the upper half of RAX; byte/word input explicitly extends.
        if width == 1:
            emit(o, w, 102)
        opcode = 236 + 2 * direction
        if width != 0:
            opcode = opcode + 1
        emit(o, w, opcode)
        if direction == 0:
            if width < 2:
                emit(o, w, 15)
                emit(o, w, 182 + width)
                emit(o, w, 192)
            store_var(o, w, v, 0)
        return 0
    if op >= @x86.irq.disable@ and op <= @x86.irq.enable@:
        if get(w, 200) != 1:
            fail(w, 65)
        if (n | t | get(w, 288)) != 0:
            fail(w, 65)
        expect(s, w, 10)
        if get(w, 40) != 0:
            return 0
        # CLI/STI, explicit privilege effect, not an authority proof.
        emit(o, w, 250 + op - @x86.irq.disable@)
        return 0
    if op >= @x86.cr0.read@ and op <= @x86.cr4.read@:
        if get(w, 200) != 1 or n != 0 or t != 1 or get(w, 288) != 1 or get(w, 256) != 0:
            return fail(w, 65)
        expect(s, w, 10)
        define(w, v, t)
        if get(w, 40) != 0:
            return 0
        # MOV RAX, CR0/CR2/CR3/CR4 (0F 20 /r). The checked token
        # interval indexes packed CR numbers 0x4320 (17184), low nibble first.
        emit(o, w, 15)
        emit(o, w, 32)
        emit(o, w, 192 + 8 * ((17184 >> (4 * (op - @x86.cr0.read@))) & 15))
        store_var(o, w, v, 0)
        return 0
    if op >= @x86.cr0.write@ and op <= @x86.cr4.write@:
        if get(w, 200) != 1 or n != 1 or at != 1 or t != 0 or get(w, 288) != 0:
            return fail(w, 65)
        expect(s, w, 10)
        if get(w, 40) != 0:
            return 0
        load_var(o, w, 0, a, 0)
        # MOV CR0/CR3/CR4, RAX. Valid state and CPL0 are caller obligations.
        # Packed CR numbers 0x430; no CR2 write is admitted.
        emit(o, w, 15)
        emit(o, w, 34)
        emit(o, w, 192 + 8 * ((1072 >> (4 * (op - @x86.cr0.write@))) & 15))
        return 0
    if op == @x86.tlb.invlpg@:
        if get(w, 200) != 1 or n != 1 or at != 1 or t != 0 or get(w, 288) != 0:
            return fail(w, 65)
        expect(s, w, 10)
        if get(w, 40) != 0:
            return 0
        load_var(o, w, 0, a, 0)
        # Typed one-operand x86 INVLPG, ModRM /7, base RAX.
        # This is the compiler's own instruction lowering, not source bytes.
        emit(o, w, 15)
        emit(o, w, 1)
        emit(o, w, 56)
        return 0
    if op >= @buffer.new@ and op <= @chain.head_mut@:
        owned_instruction(o, w, op, n, a, at)""")
    # 200..207 is a dedicated candidate profile word within the existing
    # per-phase 0..255 zeroed header; no existing state field is moved.
    # Keep the main instruction function below the fixed per-function SSA
    # name limit. The MMIO lowering is an actual Core helper, not a second
    # interpreter or a change to the emitted subject instruction sequence.
    mmio_start = "    if op == @x86.mmio.read32@ or op == @x86.mmio.write32@:"
    mmio_end = "    if op == @x86.fence.mfence@:"
    first = source.index(mmio_start)
    last = source.index(mmio_end, first)
    body = source[first:last].splitlines()[1:]
    if not body or any(line and not line.startswith("        ") for line in body):
        raise ValueError("MMIO lowering helper boundary changed")
    helper = ("\ndef mmio_instruction(s:readbuf, o:mutbuf, w:mutbuf, op:u64, n:u64, "
              "at:u64, t:u64, v:u64, bt:u64, a:u64, b:u64) -> u64:\n")
    helper += "".join(line[4:] + "\n" for line in body)
    source = (source[:first] + mmio_start + "\n"
              "        return mmio_instruction(s, o, w, op, n, at, t, v, bt, a, b)\n"
              + source[last:] + helper)
    source = extend_msr_data(source, replace_once)
    source = extend_idtr_data(source, replace_once)
    source = extend_iretq_data(source, replace_once)
    source = extend_tr_data(source, replace_once)
    source = extend_kernel_frame_data(source, replace_once)
    source = extend_kernel_irq_data(source, replace_once)
    constants = dict(constants_in)
    constants.update(layout)
    constants["MAX_INSTRUCTIONS"] = CANDIDATE_INSTRUCTIONS
    constants["MAX_RELOCATIONS"] = CANDIDATE_RELOCATIONS
    authoring = source_program_data(source, words, constants)
    document, function_names = construct_document(authoring)
    functions = document["functions"]
    blocks = [b for f in functions for b in f["blocks"]]
    ops = sum(len(b["ops"]) for b in blocks)
    # Selfhost's exact-name table counts distinct SSA definitions, not the
    # numerical suffix (authoring may preserve sparse names). Check each
    # function before attempting the independent B0/B1 replay.
    for function in functions:
        names = {v["name"] for v in function["params"]}
        for block in function["blocks"]:
            names.update(v["name"] for v in block["params"])
            for instruction in block["ops"]:
                names.update(v["name"] for v in instruction.get("out", ()))
        if len(names) > 2048 or len(function["blocks"]) > 256:
            raise ValueError(("per-function native limit", function["name"],
                              len(names), len(function["blocks"])))
    if len(functions) > CANDIDATE_FUNCTIONS or len(blocks) > CANDIDATE_BLOCKS or ops > CANDIDATE_INSTRUCTIONS:
        raise ValueError({"functions": len(functions), "blocks": len(blocks), "ops": ops})
    result = render_construction_data(document).encode('utf-8')
    if not result.startswith(HEADER) or len(result) > 1 << 20:
        raise ValueError("candidate source exceeds bootstrap envelope")
    return result, {"functions": len(functions), "blocks": len(blocks), "ops": ops}, source, authoring, document, function_names



def bounded_outer_tree(text, label):
    require(len(text.encode("utf-8")) <= MAX_SOURCE_BYTES, "source extent " + label)
    tree = ast.parse(text, filename=label)
    require(sum(1 for _ in ast.walk(tree)) <= 200000, "AST extent " + label)
    return tree

def environment():
    global START
    require(sys.implementation.name == "cpython" and sys.platform == "linux",
            "CPython Linux data constructor")
    require(sys.flags.isolated == 1 and sys.flags.ignore_environment == 1
            and sys.flags.no_site == 1 and sys.flags.dont_write_bytecode == 1
            and sys.flags.optimize == 0 and __debug__,
            "launch with python3 -I -S -B and no optimization")
    # One hard deadline for this fresh data process. Never extend or clear it.
    require(signal.SIGALRM not in signal.pthread_sigmask(signal.SIG_BLOCK, set()),
            "inherited SIGALRM mask")
    START = time.monotonic()
    resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 1 << 30))
    resource.setrlimit(resource.RLIMIT_CPU, (90, 90))
    resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_DOCUMENT_BYTES, MAX_DOCUMENT_BYTES))
    resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
    signal.signal(signal.SIGALRM, signal.SIG_DFL)
    remaining = START + MAX_WALL_SECONDS - time.monotonic()
    require(remaining > 0, "initial deadline elapsed")
    signal.setitimer(signal.ITIMER_REAL, remaining)

def construct(inputs, output):
    checkpoint()
    self_raw = read_regular(Path(__file__), MAX_SOURCE_BYTES)
    self_id = identity(self_raw)
    require(inputs.is_dir() and not inputs.is_symlink(), "fixed source root directory")
    sources, trees, records = {}, {}, []
    total = 0
    # All whole identities are checked before any selected-data construction.
    for path, expected in PINNED_FILES.items():
        raw = read_regular(inputs / path, expected["bytes"])
        require(identity(raw) == expected, "whole fixed input identity " + path)
        sources[path] = raw
        records.append({"path": path, **expected})
        total += len(raw)
    require(total <= MAX_SOURCE_BYTES and len(sources) == 22, "complete source closure extent")
    for path, raw in sources.items():
        trees[path] = bounded_outer_tree(raw.decode("utf-8", "strict"), path)
    checkpoint()
    base, words, constants, fragments = prepare_source_data(trees)
    checkpoint()
    candidate, shape, template, authoring, document, function_names = construct_kernel_authoring(
        base, words, constants)
    require(type(candidate) is bytes and candidate.startswith(HEADER), "historical header")
    require(len(candidate) <= MAX_SOURCE_BYTES, "candidate source byte bound")
    outputs = {}
    outputs["kernel-authoring-template.txt"] = write_data(
        output, "kernel-authoring-template.txt", template.encode("utf-8"))
    outputs["kernel-authoring-numeric.txt"] = write_data(
        output, "kernel-authoring-numeric.txt", authoring.encode("utf-8"))
    document_raw = json_data(document)
    require(len(document_raw) <= MAX_DOCUMENT_BYTES, "document wire bound")
    outputs["construction-document.json"] = write_data(
        output, "construction-document.json", document_raw)
    outputs["candidate.hepta"] = write_data(output, "candidate.hepta", candidate)
    require(shape == EXPECTED_SHAPE, "historical construction shape mismatch")
    require(hashlib.sha256(candidate).hexdigest() == EXPECTED_SOURCE_SHA256,
            "complete historical source SHA256 mismatch")
    body = candidate[len(HEADER):]
    derived = DERIVED_HEADER + body
    require(derived.split(b"\n", 1)[1] == candidate.split(b"\n", 1)[1],
            "first-line-only relation")
    require(len(derived) <= MAX_SOURCE_BYTES, "derived source bound")
    outputs["kernel-compiler-link-input.hepta"] = write_data(
        output, "kernel-compiler-link-input.hepta", derived)
    checkpoint()
    for row in records:
        require(identity(read_regular(inputs / row["path"], row["bytes"])) ==
                {k: row[k] for k in ("bytes", "sha256", "git_blob")}, "fixed input postcheck")
    require(identity(read_regular(Path(__file__), MAX_SOURCE_BYTES)) == self_id,
            "constructor source postcheck")
    for name, expected in outputs.items():
        require(identity(read_regular(output / name, expected["bytes"])) == expected,
                "output final postcheck")
    return {
        "schema": "heptakernel.kernel-compiler-data-source-construction.v1",
        "status": "EXACT_HISTORICAL_SOURCE_RECONSTRUCTED_NEW_HEADER_DERIVED",
        "constructor_source": self_id,
        "python": {"implementation": platform.python_implementation(),
                   "version": platform.python_version(),
                   "isolated": True, "no_site": True, "no_bytecode": True},
        "inputs": records, "input_bytes": total,
        "upstream_commit": "25c165ba7c80e3e1124acd4efb083c637fbb275a",
        "original_header": HEADER.decode("ascii"),
        "derived_header": DERIVED_HEADER.decode("ascii"),
        "shape": shape, "function_names": function_names, "outputs": outputs,
        "body_identity": identity(body),
        "complete_expected_source_sha256": EXPECTED_SOURCE_SHA256,
        "first_line_only_change": True,
        "construction_document_is_verified_program": False,
        "original_archive_recovered": False,
        "original_compiler_image_recovered": False,
        "original_image_sha256_reference_only": ORIGINAL_IMAGE_SHA256_REFERENCE,
        "new_compiler_build_observed": False,
        "whole_ready_claim_compilation_observed": False,
        "chain_fragments_constructed_as_inert_data": {
            name: {"bytes": identity(parts[0]), "relocations": parts[1]}
            for name, parts in fragments.items()},
        "old_project_module_imports": 0,
        "old_Code_instantiations": 0,
        "old_verifier_or_public_renderer_calls": 0,
        "old_bootstrap_or_test_invocations": 0,
        "compiler_executable_invocations": 0,
        "native_subject_calls": 0,
        "guest_boots": 0,
        "data_constructor_runs": 1,
        "requires_successful_process_exit": True,
        "requires_complete_stderr_and_terminal_custody": True,
        "failure_marker": "construction-failure.json",
        "elapsed_seconds": time.monotonic() - START,
        "scope": "source reconstruction and an explicit new header derivative only",
    }

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    environment()
    # The caller must select a fresh directory. All output leaves stay 0600.
    args.output.mkdir(mode=0o700, parents=False, exist_ok=False)
    try:
        report = construct(args.inputs, args.output)
        report_id = write_data(args.output, "source-construction-receipt.json", json_data(report))
        checkpoint()
        require(not (args.output / "construction-failure.json").exists(), "failure marker present")
        print(json.dumps({"status": report["status"], "receipt": report_id,
                          "historical_source": report["outputs"]["candidate.hepta"],
                          "new_compiler_input": report["outputs"]["kernel-compiler-link-input.hepta"]},
                         sort_keys=True), flush=True)
        return 0
    except Exception as error:
        message = str(error)
        failure = {"schema": "heptakernel.kernel-source-construction-failure.v1",
                   "status": "FAILED_NOT_ADMITTED",
                   "error_type": type(error).__name__, "error": message[:512],
                   "complete_error_identity": identity(message.encode("utf-8", "backslashreplace")),
                   "success_receipt_if_present_invalid": True,
                   "native_subject_calls": 0, "compiler_executable_invocations": 0,
                   "guest_boots": 0}
        try:
            write_data(args.output, "construction-failure.json", json_data(failure))
        except Exception as retention_error:
            print("failure marker could not be retained: " + type(retention_error).__name__,
                  file=sys.stderr, flush=True)
        print(json.dumps(failure, sort_keys=True), file=sys.stderr, flush=True)
        return 1

if __name__ == "__main__":
    raise SystemExit(main())
