#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Fail closed on unbounded synchronous use of the fixed disk-init boot stack.

This is an image-bound allocation/stack-pointer proof for the existing one-BSP
boot contract. It is not a general x86 verifier or a proof of arbitrary memory
safety. The runtime builder separately verifies every admitted native object,
its relocations, descriptor publication and the complete ELF32/ELF64 images.
Only the synchronous boot stack is sized here. Fault, IRQ and syscall stacks
retain their independently specified extents and entry preconditions.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile

if sys.flags.optimize or not __debug__:
    raise SystemExit('Boot-stack verification requires assertions; disable optimization')

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
from virtio_blk_legacy_support import elf

POLICY = ROOT / 'compatibility/disk-init-boot-stack-abi.json'
ENTER_TEXT_SHA256 = 'f748cde0aa3270426f5b2c328367813fc7aa1b0eb994dee217ebff33da4e5ec9'
ENTER_TAIL = bytes.fromhex('4889c4415f415e415d415c415b415a415941585d5f5e5a595b5848cf')
CONDITIONAL = frozenset(('je', 'jne', 'jb', 'jbe', 'ja', 'jae'))
ORDINARY = frozenset(('mov', 'movabs', 'movzx', 'lea', 'add', 'sub', 'and',
    'or', 'xor', 'imul', 'shl', 'shr', 'inc', 'cmp', 'test', 'sete', 'setne',
    'setb', 'setbe', 'seta', 'setae', 'cmovne', 'cld', 'std', 'cli', 'rdmsr',
    'wrmsr', 'mfence', 'in', 'out', 'lidt', 'ltr', 'str', 'nop'))
READ_ONLY = frozenset(('cmp', 'test', 'out', 'lidt', 'ltr', 'nop'))
SP_NAMES = frozenset(('rsp', 'esp', 'sp', 'spl'))
BP_NAMES = frozenset(('rbp', 'ebp', 'bp', 'bpl'))
R12_NAMES = frozenset(('r12', 'r12d', 'r12w', 'r12b'))
REG64 = ('rax', 'rcx', 'rdx', 'rbx', 'rsp', 'rbp', 'rsi', 'rdi',
         'r8', 'r9', 'r10', 'r11', 'r12', 'r13', 'r14', 'r15')


class ProofError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise ProofError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def identity(path):
    path = Path(path).resolve()
    raw = path.read_bytes()
    return dict(path=str(path), bytes=len(raw), sha256=sha(raw))


def source_paths():
    return {Path(__file__).resolve(), POLICY,
            ROOT / 'tests/test_disk_init_boot_stack.py',
            ROOT / 'tests/test_disk_init_boot_stack_repeat_decode.py',
            ROOT / 'tests/virtio_blk_legacy_support.py'}


def load_policy():
    policy = json.loads(POLICY.read_bytes())
    require(policy['schema'] == 'heptakernel.disk-init-boot-stack-abi.v1', 'unknown stack policy')
    require(policy['minimum_capacity_multiple'] == 3 and policy['additional_reserve_bytes'] == 4096,
            'stack margin policy changed')
    require(policy['separate_stack_bytes'] == dict(fault=16384, syscall=262144, irq=262144),
            'separate stack policy changed')
    require(policy['synchronous_only'] is True and policy['full_linux_acceptance'] == 'HOLD',
            'stack proof scope changed')
    require(len(policy['preconditions']) == 6 and len(policy['limitations']) == 4,
            'stack proof entry assumptions or limitations changed')
    return policy


@dataclass(frozen=True)
class Instruction:
    address: int
    raw: bytes
    operation: str
    operands: str

    @property
    def following(self):
        return self.address + len(self.raw)


def decode(raw, base, objdump):
    """Decode an immutable snapshot and require byte-for-byte total coverage.

    GNU objdump is part of the recorded trusted toolchain, not an oracle for
    stack effects. An explicit instruction/operand subset below determines
    effects. Direct control targets are also decoded independently from bytes.
    """
    with tempfile.TemporaryDirectory(prefix='hepta-boot-stack-') as directory:
        path = Path(directory) / 'text.bin'
        path.write_bytes(raw)
        run = subprocess.run([str(objdump), '-D', '-z', '-w', '-b', 'binary',
            '-m', 'i386:x86-64', '-M', 'intel', '--insn-width=16',
            '--adjust-vma=' + str(base), str(path)], capture_output=True,
            text=True, check=True, timeout=60)
        require(not run.stderr.strip(), 'decoder emitted diagnostics')
        require(path.read_bytes() == raw, 'decoder input changed')
    cursor, result = base, {}
    for line in run.stdout.splitlines():
        match = re.match(r'^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}[ \t]+)+)(.*)$', line)
        if not match:
            continue
        address, octets = int(match[1], 16), bytes.fromhex(match[2])
        rendered = match[3].split('#', 1)[0].strip()
        require(address == cursor and octets and len(octets) <= 15,
                'decoder skipped, duplicated or oversized instruction')
        require(raw[address-base:address-base+len(octets)] == octets,
                'decoder bytes differ from immutable image')
        parts = rendered.split(None, 1)
        require(parts, 'empty decoded instruction')
        result[address] = Instruction(address, octets, parts[0],
                                      parts[1] if len(parts) == 2 else '')
        cursor += len(octets)
    require(cursor == base + len(raw), 'decoder did not cover the complete text')
    return result


def direct_target(instruction):
    """Accept only the direct relative call/branch encodings we model."""
    raw, op = instruction.raw, instruction.operation
    if op == 'call' and len(raw) == 5 and raw[0] == 0xe8:
        displacement = int.from_bytes(raw[1:], 'little', signed=True)
    elif op == 'jmp' and len(raw) in (2, 5) and raw[0] == {2: 0xeb, 5: 0xe9}[len(raw)]:
        displacement = int.from_bytes(raw[1:], 'little', signed=True)
    elif op in CONDITIONAL and ((len(raw) == 2 and 0x70 <= raw[0] <= 0x7f) or
            (len(raw) == 6 and raw[0] == 0x0f and 0x80 <= raw[1] <= 0x8f)):
        displacement = int.from_bytes(raw[1:] if len(raw) == 2 else raw[2:], 'little', signed=True)
    else:
        raise ProofError(f'indirect or unsupported control transfer at {instruction.address:#x}')
    match = re.fullmatch(r'((?:0x)?[0-9a-f]+)(?:\s+<[^>]*>)?', instruction.operands)
    target = instruction.following + displacement
    require(match is not None and int(match[1], 16) == target,
            'decoder control target disagrees with instruction bytes')
    return target


def push_pop_register(instruction, pushing):
    register = instruction.operands
    require(register in REG64 and register != 'rsp', 'unsupported push/pop operand')
    index = REG64.index(register)
    wanted = (b'\x41' if index >= 8 else b'') + bytes([(0x50 if pushing else 0x58) + index % 8])
    require(instruction.raw == wanted, 'push/pop width or encoding changed')
    return register


def immediate(operands):
    parts = operands.split(',')
    require(len(parts) == 2 and re.fullmatch(r'0x[0-9a-f]+|[0-9]+', parts[1]) is not None,
            'dynamic or unparsed stack allocation')
    value = int(parts[1], 0)
    require(value <= 0x7fffffff and value % 8 == 0, 'invalid stack allocation extent')
    return value


def _frame_access(instruction, debt, bp):
    """Reject explicit stack-relative references outside reserved local bytes.

    This covers compiler spills, explicit stack probes and addresses of local
    roots. The admitted HIA memory/loan contracts remain responsible for the
    contents and subsequent uses of pointers, as in the existing native gates.
    """
    references = re.findall(r'\[([^\]]+)\]', instruction.operands)
    for expression in references:
        if not re.search(r'\b(?:rsp|esp|sp|rbp|ebp|bp)\b', expression):
            continue
        match = re.fullmatch(r'(rsp|rbp)(?:([+-])(0x[0-9a-f]+))?', expression)
        require(match is not None, 'indexed or unknown stack-relative reference')
        base = debt if match[1] == 'rsp' else bp
        require(base is not None, 'frame-relative access before frame establishment')
        displacement = (int(match[3], 16) * (1 if match[2] == '+' else -1)) if match[2] else 0
        lower = base - displacement
        require(0 <= lower <= debt, 'stack-relative reference exceeds reserved frame')
        if instruction.operation == 'lea':
            continue
        width_match = re.search(r'(BYTE|WORD|DWORD|QWORD) PTR \[' + re.escape(expression) + r'\]', instruction.operands)
        require(width_match is not None, 'unknown stack memory width')
        width = {'BYTE': 1, 'WORD': 2, 'DWORD': 4, 'QWORD': 8}[width_match[1]]
        require(lower >= width, 'stack-relative memory crosses function entry')
        destination = instruction.operands.split(',', 1)[0]
        if '[' in destination and expression in destination and instruction.operation not in READ_ONLY:
            require(bp is None or lower - width >= bp,
                    'local write can overwrite saved frame pointer or return address')


class Analyzer:
    """Path-sensitive stack debt with exact merges and an acyclic call graph.

    Native function entries are discovered from actual reachable CALL targets,
    not guessed prologues. Every reachable instruction belongs to a fully bound
    native object or one of the two explicitly modeled assembly regions.
    """
    def __init__(self, instructions, spans, symbols, terminal, limit, *, argument_sites=None, fault_gate=False, bootview=False):
        self.instructions = instructions
        self.spans = spans
        self.symbols = symbols
        self.terminal = terminal
        self.limit = limit
        self.functions = {}
        self.active = set()
        self.decoded_reachable = set()
        self.trap_sites = set()
        self.handoff_sites = set()
        self.argument_sites = argument_sites or {}
        self.argument_loads = set()
        self.stop_edges = {}
        self.failure_views = {}
        self.frame_public = None
        import framecall_contract as frame
        if frame.transferred(symbols):
            require('boot_transfer_site' in symbols, 'frame transfer requires terminal boot')
            self.frame_public = symbols['native_disk_init_callback_frame']
            fixed = frame.resident(symbols)
            self.frame_jump = self.frame_public + (0xb9 if fixed else 0xb7)
            self.stop_edges[self.frame_jump] = (symbols['native_disk_init_stop_start'], 40 if fixed else 8, 'native')
            if fixed:
                self.failure_views = {self.frame_public + 0xa2 + i * 5: b'\x68' + struct.pack('<i', word)
                                      for i, word in enumerate(reversed(frame.STOP_WORDS))}
        self.boot_public = None
        self.boot_prefix = b''
        if 'boot_transfer_site' in symbols:
            require('stop_transfer_site' in symbols or 'trap_direct_end' in symbols, 'terminal boot without terminal stop')
            self.boot_public = symbols['native_disk_init_bootflow']
            import bootflow_contract as boot
            if boot.rooted(symbols):
                self.boot_prefix = boot.ROOT_ENTRY
            else:
                self.stop_edges[symbols['boot_transfer_site']] = (self.boot_public, 0, 'boot')
            self.stop_edges[self.boot_public + len(self.boot_prefix) + (0x3c if bootview else 0x123)] = (
                symbols['native_disk_init_stop_start'], 0, 'native')
        self.stop_private = None
        self.gate_public = None
        self.gate_proof = None
        self.fault_gate = fault_gate
        if 'stop_transfer_site' in symbols or 'trap_direct_end' in symbols:
            import faultcall_contract as stop
            # source -> (destination, live bytes, source mode). These edges
            # are not calls. Neither pushes a word or has a continuation.
            public = symbols[stop.SYMBOL]
            if not stop.direct(symbols):
                self.stop_edges[symbols[stop.TRANSFER]] = (public, 0, 'boot')
            self.stop_private = stop.private(symbols)
            if stop.gated(symbols):
                self.gate_public = public
                public += stop.GATE_SIZE
            self.stop_edges[public + stop.JUMP_OFFSET] = (self.stop_private, 152, 'native')
        require(not self.fault_gate or self.gate_public is not None, 'unbound IST1 classifier')

    def _span(self, address):
        matches = [(lo, hi) for lo, hi in self.spans if lo <= address < hi]
        require(len(matches) == 1, f'call target outside bound native text: {address:#x}')
        return matches[0]

    def function(self, start, mode='native'):
        key = (start, mode)
        require(key not in self.active, f'recursive call graph at {start:#x}')
        if key in self.functions:
            return self.functions[key]
        self.active.add(key)
        entry = start
        if mode == 'native':
            lower, upper = self._span(start)
            if start == self.gate_public:
                import disk_init_fault_gate as gate
                self.gate_proof = gate.decode(self.instructions, self.symbols, self.fault_gate)
                self.decoded_reachable.update(self.gate_proof['visited'])
                entry = self.gate_proof['common']
                require(lower <= start < entry < upper, 'IST1 selector leaves the stop owner')
            if self.boot_prefix and start == self.boot_public:
                # The first four instructions set the data selectors, the
                # fifth establishes the aligned 32-bit stack, the last two
                # read the bound request and compute the view-vector base.
                for offset, size, op in ((0, 4, 'mov'), (4, 2, 'mov'), (6, 2, 'mov'),
                                         (8, 2, 'mov'), (10, 5, 'mov'), (15, 8, 'mov'), (23, 7, 'add')):
                    ins = self.instructions.get(entry)
                    require(ins and ins.operation == op and ins.raw == self.boot_prefix[offset:offset+size] and
                            entry == start + offset and ins.following <= upper, 'unbound long-mode entry')
                    self.decoded_reachable.add(entry)
                    entry = ins.following
                require(entry == start + len(self.boot_prefix) and self.symbols['boot_top'] == 0x43d000,
                        'direct boot stack differs')
            first = self.instructions.get(entry)
            second = self.instructions.get(first.following) if first else None
            require(first is not None and first.raw == b'\x55' and first.operation == 'push' and first.operands == 'rbp',
                    f'native target lacks supported frame entry at {start:#x}')
            require(second is not None and second.raw == b'\x48\x89\xe5' and second.operands == 'rbp,rsp',
                    'native target lacks canonical frame-pointer establishment')
            regions = ((lower, upper),)
        elif mode == 'parser':
            regions = ((self.symbols['invoke_parser'], self.symbols['syscall_callback']),)
        elif mode == 'boot':
            boundary = self.symbols.get('boot_flow_end', self.symbols.get('invoke_parser'))
            require(boundary is not None, 'missing explicit boot-flow boundary')
            regions = ((start, boundary),)
            if 'trap_direct_end' not in self.symbols:
                end = self.symbols['stop_transfer_end'] if self.stop_edges else self.symbols['halt_forever'] + 4
                fatal = 'fatal_trap' if self.gate_public is not None else 'fatal_status'
                regions += ((self.symbols[fatal], end),)
        else:
            raise ProofError('unknown assembly entry mode')
        # RSP origin is 16-byte aligned at boot entry, and 8 mod 16 after CALL.
        aligned_entry = self.stop_edges and start in (self.boot_public, self.symbols['native_disk_init_stop_start'])
        origin_modulo = 0 if mode == 'boot' or aligned_entry else 8
        transfers = []
        todo = [(entry, 0, None, None)]
        states, calls, maximum, chain, returns = {}, [], 0, [start], 0
        branches, divisions = {}, set()
        while todo:
            address, debt, bp, r12 = todo.pop()
            state = (debt, bp, r12)
            if address in states:
                require(states[address] == state, f'inconsistent stack at CFG merge {address:#x}')
                continue
            require(any(lo <= address < hi for lo, hi in regions),
                    f'control leaves admitted function/assembly region at {address:#x}')
            instruction = self.instructions.get(address)
            require(instruction is not None, f'control target is not an instruction boundary at {address:#x}')
            require(any(lo <= address and instruction.following <= hi for lo, hi in regions),
                    'instruction straddles bound text region')
            states[address] = state
            self.decoded_reachable.add(address)
            op, args = instruction.operation, instruction.operands
            if address == self.terminal:
                require(mode == 'native' and instruction.raw == ENTER_TAIL[:3], 'terminal identity mismatch')
                self.handoff_sites.add(address)
                continue
            if op in ('call', 'jmp', *CONDITIONAL):
                target = direct_target(instruction)
                if op != 'call':
                    branches.setdefault(target, set()).add(address)
                if address in self.stop_edges:
                    destination, live, source_mode = self.stop_edges[address]
                    require(op == 'jmp' and mode == source_mode and target == destination and
                            instruction.raw[:1] == b'\xe9' and len(instruction.raw) == 5 and
                            debt == live and (((mode == 'boot' or start in (self.boot_public, self.frame_public)) and bp is None) or
                                              (aligned_entry and start != self.boot_public and bp == 8)),
                            'wrong terminal transfer or stack alignment')
                    child = self.function(target, 'native')
                    require(child['return_sites'] == 0, 'terminal stop transfer returns')
                    bound = debt + child['bytes']
                    transfers.append(dict(address=address, target=target, caller_debt=debt, bound=bound,
                                          return_address_bytes=0))
                    if bound > maximum:
                        maximum, chain = bound, [start] + child['chain']
                    continue
                if op == 'call':
                    require(all(target != edge[0] for edge in self.stop_edges.values()),
                            'call to a jump-only stop entry')
                    child_mode = 'parser' if mode == 'boot' and target == self.symbols.get('invoke_parser') else 'native'
                    child = self.function(target, child_mode)
                    require((origin_modulo-debt) % 16 == 0, f'unaligned native call at {address:#x}')
                    bound = debt + 8 + child['bytes']
                    calls.append(dict(address=address, target=target, caller_debt=debt, bound=bound))
                    if bound > maximum:
                        maximum, chain = bound, [start] + child['chain']
                elif op == 'jmp':
                    todo.append((target, debt, bp, r12))
                    continue
                else:
                    todo.append((target, debt, bp, r12))
            elif op == 'push' and address in self.failure_views:
                index = (address - self.frame_public - 0xa2) // 5
                require(start == self.frame_public and mode == 'native' and bp is None and debt == 8 + index * 8
                        and instruction.raw == self.failure_views[address],
                        'unexpected direct callback diagnostic view')
                debt += 8
            elif op == 'push':
                register = push_pop_register(instruction, True)
                require(register != 'rbp' or (mode == 'native' and address == entry and bp is None),
                        'unexpected saved frame-pointer push')
                require(register != 'r12' or (mode == 'boot' and address == self.symbols['stop_report_arguments_site']),
                        'unmodeled saved-register push')
                debt += 8
            elif op == 'pushf':
                require(instruction.raw == b'\x9c', 'unknown flags push width')
                debt += 8
            elif op == 'pop':
                register = push_pop_register(instruction, False)
                require(register != 'rbp', 'unmodeled frame-pointer restore')
                if register == 'r12':
                    require(mode == 'boot' and instruction.following == self.symbols['stop_report_restore_return'],
                            'unexpected r12 restore')
                    r12 = None
                debt -= 8
            elif op == 'leave':
                require(instruction.raw == b'\xc9' and mode == 'native' and bp == 8,
                        'unsupported frame unwind')
                debt, bp = 0, None
            elif op == 'ret':
                require(instruction.raw == b'\xc3' and mode != 'boot' and debt == 0 and bp is None,
                        'unbalanced or unsupported return')
                returns += 1
                continue
            elif op == 'ud2':
                require(instruction.raw == b'\x0f\x0b', 'unknown synchronous trap')
                self.trap_sites.add(address)
                continue
            elif op == 'hlt':
                # The terminal callback never unwinds its private frame. Follow the
                # repeat jump too, requiring an exact stack merge after wakeup.
                if mode == 'native' and start == self.stop_private:
                    import faultcall_contract as stop
                    require(address == stop.terminal(self.symbols) + 1 and bp == 8 and debt == 456 and
                            instruction.raw == b'\xf4', 'unbound terminal stop frame')
                elif mode == 'native' and (self.frame_public is not None or 'callback_halt_site' in self.symbols):
                    import framecall_contract as contract
                    require(start == contract.halt_origin(self.symbols) and
                            address == contract.halt_site(self.symbols) + 1 and bp == 8 and debt == 632 and
                            instruction.raw == b'\xf4', 'unbound callback halt or frame')
                else:
                    require(mode == 'boot' and address == self.symbols['halt_forever'] + 1 and instruction.raw == b'\xf4',
                            'unmodeled halt path')
            elif op == 'rep':
                # Binutils 2.46 omits the default ES/DS segment names in
                # 64-bit string operands. Bind either spelling to the same
                # exact encoding; prefixes, widths and other REP operations
                # remain outside this model.
                renderings = {
                    b'\xf3\x48\xa5': ('movs QWORD PTR es:[rdi],QWORD PTR ds:[rsi]',
                                       'movs QWORD PTR [rdi],QWORD PTR [rsi]'),
                    b'\xf3\x48\xab': ('stos QWORD PTR es:[rdi],rax',
                                       'stos QWORD PTR [rdi],rax'),
                    b'\xf3\xaa': ('stos BYTE PTR es:[rdi],al',
                                   'stos BYTE PTR [rdi],al'),
                    b'\xf3\xa4': ('movs BYTE PTR es:[rdi],BYTE PTR ds:[rsi]',
                                   'movs BYTE PTR [rdi],BYTE PTR [rsi]'),
                }
                require(args in renderings.get(instruction.raw, ()),
                        'unmodeled repeated instruction')
            elif op == 'div':
                # HIA unsigned quotient/remainder uses a register-only
                # divisor. Check the complete guard and all incoming edges
                # after the reachable control-flow graph has been visited.
                require(mode == 'native' and instruction.raw == bytes.fromhex('48 f7 f1')
                        and args == 'rcx', 'unmodeled division')
                divisions.add(address)
            elif op == 'xchg':
                require(args == 'ax,ax' and instruction.raw == b'\x66\x90', 'unmodeled register exchange')
            elif op == 'cs':
                require(args.startswith('nop '), 'unsupported segment-prefixed instruction')
            elif op in ORDINARY:
                destination = args.split(',', 1)[0]
                if op not in READ_ONLY and destination in SP_NAMES:
                    if destination == 'rsp' and op in ('sub', 'add'):
                        value = immediate(args)
                        debt += value if op == 'sub' else -value
                    elif mode == 'boot' and destination == 'rsp' and op == 'and' and args == 'rsp,0xfffffffffffffff0':
                        require(r12 == debt and address == self.symbols['stop_report_arguments_site'] + 5,
                                'unmodeled stack alignment')
                        debt += (origin_modulo - debt) % 16
                    elif mode == 'boot' and op == 'mov' and args == 'rsp,r12':
                        require(r12 is not None and instruction.following + 2 == self.symbols['stop_report_restore_return'],
                                'unmodeled stack restoration')
                        debt = r12
                    else:
                        raise ProofError(f'unmodeled stack pointer mutation at {address:#x}: {op} {args}')
                elif op not in READ_ONLY and destination in BP_NAMES:
                    require(mode == 'native' and address == entry + 1 and op == 'mov' and args == 'rbp,rsp' and debt == 8,
                            'unmodeled frame pointer mutation')
                    bp = debt
                elif op not in READ_ONLY and destination in R12_NAMES:
                    require(mode == 'boot' and op == 'mov' and args == 'r12,rsp' and
                            address == self.symbols['stop_report_arguments_site'] + 2,
                            'callee can clobber the fail-stop saved stack pointer')
                    r12 = debt
                if address in self.argument_sites:
                    owner, depth, disp = self.argument_sites[address]
                    require(mode == 'native' and start == owner and bp == 8 and debt == depth and
                            op == 'mov' and args == f'rax,QWORD PTR [rbp+{disp:#x}]' and
                            instruction.raw == b'\x48\x8b\x85' + struct.pack('<I', disp),
                            'unbound incoming stack argument read')
                    self.argument_loads.add(address)
                else:
                    _frame_access(instruction, debt, bp)
            else:
                raise ProofError(f'unsupported instruction at {address:#x}: {op} {args}')
            require(0 <= debt <= self.limit, f'stack extent exhausted or above entry at {address:#x}')
            require(bp is None or debt >= bp,
                    f'stack pointer crosses the live saved-frame-pointer slot at {address:#x}')
            if debt > maximum:
                maximum, chain = debt, [start]
            require(maximum <= self.limit, f'transitive stack extent exhausted at {address:#x}')
            todo.append((instruction.following, debt, bp, r12))
        for site in divisions:
            # test rcx,rcx / jne +2 / ud2 / xor edx,edx / div rcx.
            # Reaching DIV implies a nonzero divisor and RDX:RAX < RCX * 2**64.
            guard = ((9, '48 85 c9'), (6, '75 02'), (4, '0f 0b'), (2, '31 d2'))
            require(all(site - n in states and self.instructions[site - n].raw == bytes.fromhex(octets)
                        for n, octets in guard), 'missing unsigned division guard')
            require(not branches.get(site - 6) and branches.get(site - 2) == {site - 6}
                    and not branches.get(site), 'entry inside unsigned division guard')
        result = dict(start=start, mode=mode, bytes=maximum, chain=chain,
                      instructions=len(states), return_sites=returns, calls=calls)
        if self.boot_prefix and start == self.boot_public:
            result['entry_instructions'] = 7
            result['instructions'] += 7
        if start == self.gate_public:
            result['instructions'] += len(self.gate_proof['visited'])
            result['ist1'] = self.gate_proof
        if transfers:
            result['transfers'] = transfers
        self.active.remove(key)
        self.functions[key] = result
        return result


def bootstrap_prefix(symbols, *, bootstrap=False):
    """Exact 32-bit bootstrap: no stack accesses; CLI precedes its far jumps."""
    u32 = lambda value: struct.pack('<I', value)
    value = bytearray.fromhex('fa fc a3')
    value += u32(symbols['boot_request']) + bytes.fromhex('89 1d') + u32(symbols['boot_request'] + 8)
    value += bytes.fromhex('0f 01 15') + u32(symbols['gdt_ptr'])
    value += b'\xea' + u32(symbols['protected32']) + bytes.fromhex('08 00')
    require(symbols['_start'] + len(value) == symbols['protected32'], 'protected32 entry moved')
    value += bytes.fromhex('66 b8 10 00 8e d8 8e c0 8e d0 bc') + u32(symbols['boot_top'])
    if bootstrap:
        require(symbols['_start'] + len(value) == symbols['boot_tables_ready'], 'table load boundary moved')
    else:
        value += b'\xb8' + u32(symbols['pdpt']) + bytes.fromhex('83 c8 07 a3') + u32(symbols['pml4'])
        value += bytes.fromhex('83 e0 fb a3') + u32(symbols['pml4'] + 256 * 8)
        value += b'\xb8' + u32(symbols['kernel_pd']) + bytes.fromhex('83 c8 07 a3') + u32(symbols['pdpt'])
        value += b'\xbf' + u32(symbols['kernel_pd'])
        value += bytes.fromhex('b8 83 00 00 00 b9 00 02 00 00 89 07 05 00 00 20 00 83 c7 08 e2 f4')
    value += bytes.fromhex('0f 20 e0 25 ff ef de ff 83 c8 20 0f 22 e0 b8') + u32(symbols['pml4'])
    value += bytes.fromhex('0f 22 d8 b9 80 00 00 c0 0f 32 0d 00 09 00 00 0f 30 0f 20 c0 0d 00 00 01 80 0f 22 c0 ea')
    import bootflow_contract as boot
    if boot.rooted(symbols):
        require(bootstrap and symbols['_start'] + len(value) - 1 == symbols[boot.TAIL],
                'missing protected-mode boot selector')
        value += u32(symbols[boot.SYMBOL]) + bytes.fromhex('18 00')
        require(symbols['_start'] + len(value) == symbols['boot_flow_end'] == symbols['trap_0'],
                'direct entry leaves extra transport')
    else:
        value += u32(symbols['long64']) + bytes.fromhex('18 00')
        require(symbols['_start'] + len(value) == symbols['long64'], 'long64 entry moved')
    return bytes(value)


def prove(executable, symbols, *, candidate_bytes=None, entrycall=False, imagecall=False, earlycall=False, pipeline=False,
          bootflow=False, bootstrap=False, boot_records=False, early_records=False, boot_arguments=False,
          bootvector=False, startup_object=None, vector_object=None, layout_object=None, bootview=False):
    import bootflow_contract as boot
    bootroot = boot.rooted(symbols)
    import disk_init_boot_view as view
    require(type(bootview) is bool and (not bootview or bootroot), 'missing direct entry for resident views')
    require(type(bootvector) is bool and bootvector == boot.vectored(symbols) and
            (not bootvector or boot_arguments), 'boot vector profile differs')
    require(type(boot_arguments) is bool and boot_arguments == ('bootflow_words' in symbols) and
            (not boot_arguments or (bootflow and boot_records)), 'argument startup profile differs')
    require(type(early_records) is bool and early_records == ('early_records_site' in symbols) and
            (not early_records or earlycall), 'early initialization profile differs')
    require(type(boot_records) is bool and (not boot_records or bootstrap), 'boot records require initialized tables')
    require(type(bootstrap) is bool and bootstrap == ('boot_tables_ready' in symbols),
            'inconsistent boot table profile')
    require(type(imagecall) is bool, 'invalid image transport profile')
    require(type(earlycall) is bool, 'invalid early startup transport profile')
    require(type(pipeline) is bool and pipeline == ('native_disk_init_pipeline' in symbols) and
            (not pipeline or (imagecall and earlycall)), 'incomplete pipeline transport')
    require(type(bootflow) is bool and bootflow == ('native_disk_init_bootflow' in symbols) and
            (not bootflow or (imagecall and earlycall and entrycall and not pipeline)),
            'incomplete boot flow transport')
    boottail = 'boot_transfer_site' in symbols
    import faultcall_contract as stop_contract
    import disk_init_native_callback as native_callback
    faultgate = stop_contract.gated(symbols)
    bootpair = boottail or 'bootpair_site' in symbols
    require(not bootpair or (bootvector and (faultgate or 'stopvector_site' in symbols)), 'unbound boot result pair')
    profiles = {}
    nested = {}
    if bootflow:
        import disk_init_bootflow as coordinator
        profiles['bootflow'] = (coordinator, 0 if bootvector else 80, 200)
        nested = view.EDGES if bootview else coordinator.contract.PAIR_EDGES if bootpair else coordinator.contract.STACK_EDGES
        origin = view.origin(symbols) if bootview else coordinator.contract.private_address(symbols)
        native_frames = {coordinator.contract.EARLY: 416 if bootpair else 928,
                         coordinator.contract.IMAGE: 416 if bootview else 352}
    if pipeline:
        import disk_init_pipeline as coordinator
        profiles['pipeline'] = (coordinator, 64, 184)
        native_frames = {coordinator.contract.EARLY: 656, coordinator.contract.IMAGE: 656}
        nested = coordinator.contract.STACK_EDGES
        origin = coordinator.contract.private_address(symbols)
    if imagecall:
        import disk_init_image_prepare as prepare
        profiles['image'] = (prepare, 16, 136)
    if earlycall:
        import disk_init_early_start as startup
        profiles['early'] = (startup, 32, 152)
    profile_sources = {path: identity(path) for profile, _, _ in profiles.values()
                       for path in profile.source_paths()}
    if bootview:
        profile_sources.update({path: identity(path) for path in view.source_paths()})
    import disk_init_bootdata as data_owner
    if layout_object is not None:
        require(vector_object is not None and layout_object.name == 'runtime.o',
                'native data layout requires the vector object')
        profile_sources.update({path: identity(path) for path in data_owner.proof_inputs(layout_object.parent)})
    import disk_init_trapbank as bank
    if vector_object is not None:
        require(startup_object is not None, 'vector object requires native startup')
        profile_sources.update({path: identity(path) for path in bank.source_paths() | {vector_object}})
    import disk_init_start32 as entry32
    if startup_object is not None:
        require(bootroot, 'protected-mode compiler requires the direct native entry')
        profile_sources.update({path: identity(path) for path in entry32.source_paths() | {startup_object}})
    if early_records:
        import disk_init_early_records as live
        profile_sources.update({path: identity(path) for path in live.source_paths()})
    if bootstrap:
        import disk_init_boot_tables as initial_tables
        profile_sources.update({path: identity(path) for path in initial_tables.source_paths()})
    if boot_records:
        import disk_init_boot_records as records
        profile_sources.update({path: identity(path) for path in records.source_paths()})
    if boot_arguments:
        import disk_init_boot_arguments as arguments
        profile_sources.update({path: identity(path) for path in arguments.source_paths()})
    stopvector = faultgate or 'stopvector_site' in symbols
    if stopvector:
        import disk_init_fault_stop as shared_stop
        require(bootvector and ('callback_framevector_site' in symbols or 'callback_transfer_site' in symbols or native_callback.direct(symbols)), 'wrong boot stop convention')
        profile_sources.update({path: identity(path) for path in shared_stop.source_paths()})
    require(type(entrycall) is bool, 'invalid handoff profile')
    if entrycall:
        import disk_init_user_entry as entry
        entry_sources = {path: identity(path) for path in entry.source_paths() | entry.ready.source_paths()}
    checker_before, policy_before = identity(Path(__file__)), identity(POLICY)
    policy = load_policy()
    configured = symbols['boot_top'] - symbols['boot_stack']
    wanted = configured if candidate_bytes is None else candidate_bytes
    require(configured in (262144, 65536) and wanted in (262144, 65536), 'unsupported stack extent')
    require(symbols['boot_top'] % 16 == symbols['boot_stack'] % 16 == 0, 'misaligned boot extent')
    for stem, extent in (('fault', 16384), ('syscall', 262144), ('irq', 262144)):
        require(symbols[stem + '_top'] - symbols[stem + '_stack'] == extent,
                'separate stack extent changed')
    image_rows = executable['executable_binding']['images']
    require([row['bits'] for row in image_rows] == [64, 32], 'missing ELF64/ELF32 bindings')
    image_data, sections, parsed_images = [], [], []
    for name in ('linked', 'image'):
        row = executable[name]
        raw = Path(row['path']).read_bytes()
        require(identity(row['path']) == row, 'image identity changed')
        image_data.append(raw)
        parsed_images.append(elf(raw))
        sections.append(parsed_images[-1]['sections']['.text'])
    require(sections[0]['address'] == sections[1]['address'] and sections[0]['data'] == sections[1]['data'],
            'ELF32 and ELF64 loaded text differ')
    text_base, text = sections[0]['address'], sections[0]['data']
    require(all(parsed['entry'] == symbols['_start'] for parsed in parsed_images), 'unexpected loader entry')
    symbol_names = ('_start', 'protected32', 'long64', 'boot_request', 'gdt_ptr', 'pdpt',
        'pml4', 'kernel_pd', 'boot_stack', 'boot_top', 'fault_stack', 'fault_top',
        'syscall_stack', 'syscall_top', 'irq_stack', 'irq_top',
        native_callback.name(symbols), 'fatal_status', 'halt_forever', 'stop_report_arguments_site',
        'stop_report_restore_return', 'enter_call_site', 'initial_frame', 'user_context',
        '__kernel_start', '__kernel_end')
    if bootroot:
        require(native_callback.direct(symbols) and boot_arguments and bootstrap and
                not {boot.VECTOR, 'bootflow_arguments_site'}.intersection(symbols), 'unsupported direct entry')
        symbol_names = tuple(name for name in symbol_names if name != 'long64')
    haltstop = stop_contract.terminal_transfer(symbols)
    if haltstop:
        import disk_init_stop_transfer as transfer
        require(stopvector and bootpair, 'stop transfer requires paired boot result')
        symbol_names = tuple(name for name in symbol_names if name not in ('halt_forever', 'stop_report_restore_return'))
        symbol_names += ('native_disk_init_stop_start',)
        if not stop_contract.direct(symbols):
            symbol_names += ('stop_transfer_site', 'stop_transfer_end')
        if faultgate:
            symbol_names = tuple(name for name in symbol_names if name not in ('fatal_status', 'stop_report_arguments_site'))
            symbol_names += (stop_contract.DIRECT_END if stop_contract.direct(symbols) else 'fatal_trap',)
    if entrycall:
        require('boot_flow_end' in symbols and 'enter_call_site' not in symbols, 'ambiguous HIA handoff profile')
        symbol_names = tuple(name for name in symbol_names if name != 'enter_call_site') + (
            'enter_call_return', 'stop_outcome_returned', entry.contract.SYMBOL, entry.contract.READY, entry.contract.TERMINAL)
    if boottail:
        require(haltstop and bootflow, 'incomplete terminal boot chain')
        symbol_names = tuple(name for name in symbol_names if name not in ('enter_call_return', 'stop_outcome_returned'))
        symbol_names += ('boot_transfer_site',)
    for profile, _, _ in profiles.values():
        if profile.contract.SYMBOL in nested:
            symbol_names += profile.EXTERNAL
        elif boottail and profile is coordinator:
            if not bootroot:
                symbol_names += (profile.SITES[0],)
            symbol_names += (*profile.SITES[3:], *profile.EXTERNAL)
        else:
            symbol_names += profile.SITES + profile.EXTERNAL
    if imagecall:
        symbol_names += ('USER_LOAD',)
    if earlycall:
        symbol_names += ('CTX', 'paging_receipt', 'user_context_request')
    if 'boot_flow_end' in symbols:
        require('invoke_parser' not in symbols, 'ambiguous assembly parser boundary')
        successor = 'trap_0' if native_callback.direct(symbols) else 'syscall_callback'
        require(symbols['boot_flow_end'] == symbols[successor],
                'native-fetch boot flow ends at the wrong entry')
        symbol_names += ('boot_flow_end',)
        assembly_flow = 'direct-long-entry-v1' if bootroot else 'native-exec-fetch-v1'
    else:
        require('invoke_parser' in symbols and symbols['long64'] < symbols['invoke_parser'] < symbols['syscall_callback'],
                'missing legacy parser-shim boundary')
        symbol_names += ('invoke_parser',)
        assembly_flow = 'legacy-parser-shim-v1'
    for parsed in parsed_images:
        require({name for name in ('boot_flow_end','invoke_parser') if name in parsed['symbols']} ==
                {name for name in ('boot_flow_end','invoke_parser') if name in symbols},
                'boot-flow boundary symbols differ from linked image')
        require(all(parsed['symbols'][name]['value'] == symbols[name] for name in symbol_names),
                'stack/control symbol differs from linked image')
    def take(address, size):
        offset = address - text_base
        require(0 <= offset and offset + size <= len(text), 'code region outside loaded text')
        return text[offset:offset + size]
    if bootstrap:
        for image in parsed_images:
            initial_tables.bind(image, symbols)
    if boot_records:
        digests = [records.bind(image, symbols) for image in parsed_images]
        require(digests[0] == digests[1], 'initialized system records differ')
    require(all(view.selected(image) == bootview for image in parsed_images), 'wrong resident view profile')
    require(all((data_owner.ABI in image['sections']) == (layout_object is not None) for image in parsed_images),
            'native data layout object selection differs')
    if layout_object is not None:
        layout = data_owner.metadata(layout_object.parent, parsed_images, symbols)
        require(layout['executable_bytes'] == 0 and layout['layout_symbols'] == 168, 'unexpected layout contents')
    require(all((bank.ABI in image['sections']) == (vector_object is not None) for image in parsed_images),
            'unbound exception vector object')
    if vector_object is not None:
        bank.verify(parsed_images, symbols, vector_object.read_bytes())
    require(all((entry32.ABI in image['sections']) == (startup_object is not None) for image in parsed_images),
            'unbound protected-mode entry')
    prefix = bootstrap_prefix(symbols, bootstrap=bootstrap)
    if startup_object is not None:
        require(entry32.verify(parsed_images, symbols, startup_object.read_bytes()) == sha(prefix),
                'protected-mode object differs from stack prefix')
    require(take(symbols['_start'], len(prefix)) == prefix, 'unmodeled 32-bit bootstrap')
    if not bootroot:
        long_prefix = bytes.fromhex('66 b8 10 00 8e d8 8e c0 8e d0 48 8d 25')
        long_prefix += struct.pack('<i', symbols['boot_top'] - (symbols['long64'] + len(long_prefix) + 4))
        require(take(symbols['long64'], len(long_prefix)) == long_prefix, 'unmodeled initial RSP setup')
    if haltstop:
        assembly_end = stop_contract.assembly_end(symbols)
        for image in parsed_images:
            transfer.bind(image, symbols)
    else:
        assembly_end = symbols['halt_forever'] + 4
        require(take(symbols['halt_forever'], 4) == bytes.fromhex('fa f4 eb fc'), 'fail-stop terminal changed')
    rows = image_rows[0]['native']
    require(rows == image_rows[1]['native'], 'image native regions differ')
    spans, names, terminal, enter_region, enter_export = [], {}, None, None, None
    for row in rows:
        base, size = row['text_base'], row['text_bytes']
        raw = take(base, size)
        require(sha(raw) == row['loaded_text_sha256'], 'bound native text changed')
        require(size > 0, 'empty native text region')
        spans.append((base, base + size))
        for name, address in row['exports'].items():
            require(base <= address < base + size and address not in names, 'invalid or aliased native export')
            names[address] = name
        if 'native_enter_user' in row['exports']:
            require(terminal is None and size == 334 and row['exports']['native_enter_user'] == base + 290,
                    'enter-user object layout changed')
            require(sha(raw) == ENTER_TEXT_SHA256 and not row['relocations'], 'unreviewed enter-user implementation')
            terminal = base + 260
            enter_region, enter_export = (base, base + size), row['exports']['native_enter_user']
            require(take(terminal, len(ENTER_TAIL)) == ENTER_TAIL, 'unreviewed stack handoff tail')
    require(terminal is not None, 'missing bound user entry')
    require(symbols['initial_frame'] == symbols['user_context'] + 32 and
            symbols['__kernel_start'] <= symbols['initial_frame'] and
            symbols['initial_frame'] + 160 <= symbols['__kernel_end'],
            'user handoff frame is not the fixed complete resident root')
    require(symbols['initial_frame'] + 160 <= symbols['boot_stack'] or
            symbols['initial_frame'] >= symbols['boot_top'], 'user handoff frame overlaps boot stack')
    if entrycall:
        handoff = entry.bind_owners(parsed_images, symbols, rows)
        enter_call = handoff['call_site']
        enter_arguments, enter_lea = handoff['argument_site'], handoff['argument']
    else:
        enter_call = symbols['enter_call_site']
        enter_arguments = enter_call - 7
        enter_lea = bytes.fromhex('48 8d 3d') + struct.pack('<i', symbols['initial_frame'] - enter_call)
    require(enter_arguments + len(enter_lea) == enter_call and
            take(enter_arguments, len(enter_lea)) == enter_lea, 'unbound boot user-frame argument')
    spans.sort()
    require(all(left[1] <= right[0] for left, right in zip(spans, spans[1:])), 'overlapping native code spans')
    require(spans[0][0] >= assembly_end, 'native spans overlap boot assembly')
    objdump = Path(shutil.which('objdump') or '').resolve()
    require(objdump.is_file(), 'objdump unavailable')
    tool_before = identity(objdump)
    # Decode one complete 64-bit suffix; branch reachability selects the proof
    # domain. 32-bit bytes are handled only by the exact prefix binding above.
    start = symbols['trap_0' if bootroot else 'long64']
    instructions = decode(take(start, text_base + len(text) - start), start, objdump)
    profiles_bound, argument_sites = {}, {}
    for key, (profile, stack_bytes, depth) in profiles.items():
        owner = symbols[profile.contract.SYMBOL]
        profiles_bound[key] = profile.bind_owners(parsed_images, symbols, rows)
        incoming = () if bootvector and key == 'bootflow' else profile.READS
        require(tuple(disp for _, disp in incoming) == tuple(range(16, 16 + stack_bytes, 8)),
                'unexpected incoming stack layout')
        for offset, disp in incoming:
            require(owner + offset not in argument_sites, 'overlapping stack loads')
            argument_sites[owner + offset] = (owner, depth, disp)
    analyzer = Analyzer(instructions, spans, symbols, terminal, wanted, argument_sites=argument_sites, bootview=bootview)
    root = (analyzer.function(symbols[boot.SYMBOL], 'native') if bootroot else
            analyzer.function(start + len(long_prefix), 'boot'))
    if stopvector:
        for image in parsed_images:
            shared_stop.bind(image, symbols)
        stops = [c for c in root['calls'] if c['target'] == symbols[shared_stop.contract.SYMBOL]]
        if haltstop:
            required = set(analyzer.stop_edges)
            if boottail:
                import disk_init_boot_transfer as tails
                protected = tails.protected_edge(prefix, symbols, root['bytes']) if bootroot else None
                boot_edges = tails.edges(analyzer, root, symbols, protected=protected, resident=bootview)
                # The assembly stop jump remains reachable only from fault and callback paths.
                if not stop_contract.direct(symbols):
                    required.remove(symbols['stop_transfer_site'])
                if analyzer.frame_public is not None:
                    required.remove(analyzer.frame_jump)
            else:
                transfer.edge(root, symbols)
            require(not stops and required <= analyzer.decoded_reachable and
                    shared_stop.contract.terminal(symbols) in analyzer.decoded_reachable,
                    'missing boot stop transfers or reachable terminal')
        else:
            require(len(stops) == 1 and stops[0]['address'] == symbols['stop_report_call_site'] and
                    stops[0]['caller_debt'] == 0, 'boot stop alignment changed')
    if boot_arguments:
        if not bootroot:
            require(symbols['bootflow_arguments_site'] == start + len(long_prefix),
                    'boot arguments must follow the bootstrap prefix')
        if bootroot:
            owner = symbols[boot.SYMBOL]
            first_lane = origin + view.READS[0] if bootview else owner + boot.prefix(symbols) + 25
            require(owner + 15 in analyzer.decoded_reachable and owner + 23 in analyzer.decoded_reachable and
                    all(first_lane + 7 * i in analyzer.decoded_reachable for i in range(32)),
                    'unreachable root pointer or lane transfer')
        elif bootvector:
            site = symbols['bootvector_site']
            owner = symbols[coordinator.contract.SYMBOL]
            require(site == start + len(long_prefix) and site in analyzer.decoded_reachable and
                    instructions[site].raw == arguments.transport(symbols) and
                    symbols['boot_transfer_site' if boottail else 'bootflow_call_site'] == site + 7 and
                    all(owner + (25 if boottail else 11) + 7 * i in analyzer.decoded_reachable for i in range(32)),
                    'missing vector pointer or unreachable lane transfer')
        else:
            # CLI and CLD are bound in the bootstrap prefix. The block is
            # copied to freshly reserved stack space before the register pops.
            site = symbols['bootflow_copy_site']
            require(site in analyzer.decoded_reachable and instructions[site].raw == bytes.fromhex('f3 48 a5') and
                    symbols['bootflow_call_site'] == site + 11, 'boot argument copy is not the initial transport')
        arg_hashes = [arguments.bind(image, symbols) for image in parsed_images]
        require(arg_hashes[0] == arg_hashes[1], 'boot argument bytes differ')
    require(analyzer.handoff_sites == {terminal}, 'user handoff was not reached by boot graph')
    require(enter_arguments in analyzer.decoded_reachable and enter_call in analyzer.decoded_reachable,
            'bound user-frame argument is not reached by boot graph')
    for address in analyzer.decoded_reachable:
        instruction = instructions[address]
        if instruction.operation in ('jmp', *CONDITIONAL):
            require(not (enter_arguments < direct_target(instruction) <= enter_call),
                    'user handoff call can bypass its bound frame argument')
            for profile, _, _ in profiles.values():
                if profile.contract.SYMBOL in nested:
                    first, call, _ = nested[profile.contract.SYMBOL]
                    lower, upper = origin + first, origin + call + 9
                elif bootroot and profile is coordinator:
                    lower, upper = symbols[boot.SYMBOL], symbols[boot.SYMBOL] + boot.prefix(symbols) + (0x25 if bootview else 0x10c)
                else:
                    first, _, _, end, _ = profile.SITES
                    lower, upper = symbols[first], symbols[end]
                require(not (lower < direct_target(instruction) < upper),
                        'boot call bypasses its argument or return sequence')
    require(analyzer.argument_loads == set(argument_sites), 'unreachable stack argument load')
    argument_proof = {}
    if faultgate:
        require(analyzer.gate_proof and not analyzer.gate_proof['fault'] and
                analyzer.gate_proof['additional_bytes'] == 0, 'boot entered the IST1 save sequence')
        argument_proof['ist1'] = analyzer.gate_proof
        # The 32-bit prefix is byte-bound above. Decode every subsequent
        # architecture instruction through the last exception jump.
        current, decoded = start, 0
        while current < assembly_end:
            instruction = instructions[current]
            require(not instruction.operation.startswith(('call', 'ret')) and
                    current < instruction.following <= assembly_end, 'assembly CALL or return remains')
            current = instruction.following
            decoded += 1
        if vector_object is not None:
            require(start == symbols['trap_stubs_start'] and current == symbols['trap_direct_end'] and
                    decoded == 3 * 256 - len(bank.direct.fault.ERROR_VECTORS), 'vector code span differs')
            argument_proof.update(assembly_instructions=0, vector_instructions=decoded,
                                  trapbank_object_sha256=bank.OBJECT)
            if layout_object is not None:
                argument_proof.update(bootdata_object_sha256=layout['object_sha256'],
                                      bootdata_symbols=layout['layout_symbols'],
                                      bootdata_executable_bytes=layout['executable_bytes'])
        else:
            argument_proof['assembly_instructions'] = decoded
    for key, (profile, stack_bytes, _) in profiles.items():
        owner = symbols[profile.contract.SYMBOL]
        lo, hi = analyzer._span(owner)
        sites = [call for row in analyzer.functions.values() for call in row['calls']
                 if lo <= call['target'] < hi and not lo <= call['address'] < hi]
        if profile.contract.SYMBOL in nested:
            first, call, lanes = nested[profile.contract.SYMBOL]
            # The saved frame pointer and the caller's private frame
            # precede this provider's arguments. Require each push and the
            # immediate cleanup to be reached by the decoded call graph.
            site = origin + call
            debt = 8 + native_frames[profile.contract.SYMBOL] + stack_bytes
            required_sites = [origin + first + 8 * i + 7 for i in range(len(lanes))] + [site, site + 5]
            require(8 * len(lanes) == stack_bytes, 'wrong nested argument stack size')
        elif boottail and key == 'bootflow':
            require(not sites and stack_bytes == 0, 'terminal boot still has a caller')
            sites = [boot_edges['entry']] if bootroot else root['transfers']
            site, debt = symbols['boot_transfer_site'], 0
            required_sites = [owner, owner + 15, owner + 23] if bootroot else [symbols['bootflow_arguments_site'], site]
        else:
            site, debt = symbols[profile.SITES[1]], stack_bytes
            required_sites = [symbols[name] for name in profile.SITES]
        require(len(sites) == 1 and sites[0]['address'] == site and
                sites[0]['target'] == owner and sites[0]['caller_debt'] == debt and
                all(addr in analyzer.decoded_reachable for addr in required_sites),
                'expected one complete stack argument transport')
        require(profile.bind_owners(parsed_images, symbols, rows) == profiles_bound[key],
                'stack argument bindings changed')
        if bootvector and key == 'bootflow':
            owner += boot.prefix(symbols)
            if bootview:
                argument_proof['bootflow_vector_reads'] = [origin + offset for offset in view.READS]
                argument_proof['bootflow_wrapper_copies'] = 0
            else:
                argument_proof['bootflow_vector_reads'] = [owner + (25 if boottail else 11) + i * 14 for i in range(16)]
            argument_proof['bootflow_argument_reads'] = []
            if boottail:
                result_reads = ([origin + offset for offset in view.RESULT_READS] if bootview
                                else [owner + 0x10c, owner + 0x113])
                require(all(site in analyzer.decoded_reachable for site in result_reads),
                        'unreachable boot result or tag')
                argument_proof['boot_result_reads'] = result_reads
                argument_proof['boot_transfer'] = boot_edges
            elif bootpair:
                result_reads = [owner + 0xfe, owner + 0x105]
                require(all(site in analyzer.decoded_reachable for site in result_reads) and
                        symbols['bootpair_site'] == symbols['bootflow_call_return'] == symbols['enter_call_return'],
                        'unreachable boot pair or unexpected return guard')
                argument_proof['boot_result_reads'] = result_reads
        else:
            argument_proof[key + '_argument_reads'] = [owner + offset for offset, _ in profile.READS]
        kind = '_transfer' if boottail and key == 'bootflow' else '_call'
        argument_proof[key + kind + '_site'] = sites[0]['address']
        argument_proof[key + kind + '_debt'] = debt
    if bootflow:
        target = symbols[entry.contract.SYMBOL]
        lo, hi = analyzer._span(target)
        calls = [call for row in analyzer.functions.values() for call in row['calls']
                 if lo <= call['target'] < hi and not lo <= call['address'] < hi]
        user_call = origin + (view.USER_CALL if bootview else 0x9a9)
        require(len(calls) == 1 and calls[0]['target'] == target and calls[0]['address'] == user_call
                and calls[0]['caller_debt'] == (424 if bootpair else 936), 'unbound user entry caller')
        require(not any(ins.operation in ('jmp', *CONDITIONAL) and
                        user_call - 0x3c < direct_target(ins) <= user_call
                        for ins in (instructions[at] for at in analyzer.decoded_reachable)),
                'user entry call bypasses its arguments')
        argument_proof['user_entry_call_site'] = calls[0]['address']
        argument_proof['user_entry_call_debt'] = calls[0]['caller_debt']
    require(all(identity(path) == receipt for path, receipt in profile_sources.items()), 'stack profiles changed')
    enter_calls = [call for row in analyzer.functions.values() for call in row['calls']
                   if enter_region[0] <= call['target'] < enter_region[1] and
                   not enter_region[0] <= call['address'] < enter_region[1]]
    require(len(enter_calls) == 1 and enter_calls[0]['address'] == enter_call and
            enter_calls[0]['target'] == enter_export, 'user handoff has an unbound external caller')
    if entrycall:
        require(all(identity(path) == receipt for path, receipt in entry_sources.items()) and
                entry.bind_owners(parsed_images, symbols, rows) == handoff, 'entry source or owner changed')
    require(root['bytes'] * policy['minimum_capacity_multiple'] + policy['additional_reserve_bytes'] <= wanted,
            'boot stack lacks required transitive-bound margin')
    require(identity(objdump) == tool_before, 'decoder identity changed during proof')
    require(identity(Path(__file__)) == checker_before and identity(POLICY) == policy_before,
            'checker or policy changed during proof')
    for name, before in zip(('linked', 'image'), image_data):
        require(Path(executable[name]['path']).read_bytes() == before, 'image changed during proof')
    function_rows = []
    for (address, mode), row in sorted(analyzer.functions.items()):
        function_rows.append({**row, 'name': names.get(address, mode + '@' + hex(address))})
    return dict(schema='heptakernel.disk-init-boot-stack-proof.v1', status='PASS',
        scope='synchronous fixed one-BSP boot stack before native user handoff',
        runtime_qualified=False, full_linux_acceptance='HOLD',
        configured_stack_bytes=configured, evaluated_stack_bytes=wanted,
        candidate_only=candidate_bytes is not None, boot_stack_address=symbols['boot_stack'],
        assembly_boot_flow=assembly_flow,
        boot_top_address=symbols['boot_top'], maximum_stack_bytes=root['bytes'],
        evaluated_stack_base=symbols['boot_top']-wanted,
        unused_stack_bytes=wanted-root['bytes'],
        required_stack_bytes=root['bytes'] * policy['minimum_capacity_multiple'] + policy['additional_reserve_bytes'],
        minimum_capacity_multiple=policy['minimum_capacity_multiple'],
        additional_reserve_bytes=policy['additional_reserve_bytes'],
        longest_path=[names.get(address, 'function@' + hex(address)) for address in root['chain']],
        reachable_functions=len(function_rows), reachable_instructions=len(analyzer.decoded_reachable),
        synchronous_trap_sites=len(analyzer.trap_sites), indirect_calls=0, recursive_calls=0,
        early_exception_recovery_qualified=False,
        preactivation_trap_is_precondition_violation=True,
        postactivation_trap_uses_separate_ist1_under_existing_contract=True,
        unknown_instructions=0, unknown_stack_mutations=0, inconsistent_stack_merges=0,
        function_boundaries_inferred_from_prologues=False,
        all_reachable_direct_calls_analyzed=True, return_addresses_included=True,
        fixed_frame_spills_and_manual_alignment_included=True,
        interrupt_flag_cannot_be_enabled_before_handoff=True,
        **argument_proof,
        bootstrap_32bit_stack_accesses=0, bootstrap_prefix_sha256=sha(prefix),
        **(dict(bootstrap_object_sha256=entry32.OBJECT, bootstrap_absolute_relocations=7)
           if startup_object is not None else {}),
        **(dict(early_records_sha256=live.SOURCE_SHA, early_records_bytes=672) if early_records else {}),
        **(dict(boot_records_sha256=digests[0], boot_vector_count=256) if boot_records else {}),
        **(dict(boot_arguments_sha256=arg_hashes[0], boot_arguments_copy_bytes=0 if bootvector else 128,
                boot_register_pops=0 if bootvector else 6) if boot_arguments else {}),
        **(dict(bootstrap_table_sha256=initial_tables.TABLE_SHA,
                bootstrap_initialized_pages=3, bootstrap_assembly_page_stores=0) if bootstrap else {}),
        enter_user_handoff=dict(address=terminal, complete_object_text_sha256=ENTER_TEXT_SHA256,
            tail_hex=ENTER_TAIL.hex(), external_frame_bytes=160, terminal_for_boot_stack=True,
            frame_address=symbols['initial_frame'], argument_site=enter_arguments,
            argument_hex=enter_lea.hex(), frame_disjoint_from_boot_stack=True,
            single_bound_external_call=True, argument_cannot_be_bypassed=True,
            **(dict(entrycall=True, caller_object_sha256=entry.contract.OBJECT,
                    caller_source_sha256=entry.SOURCE_SHA, external_call_site=enter_call) if entrycall else {})),
        unchanged_separate_stack_bytes=dict(fault=16384, syscall=262144, irq=262144),
        preconditions=policy['preconditions'], limitations=policy['limitations'],
        images={name: executable[name] for name in ('linked', 'image')},
        complete_loaded_text_sha256=sha(text), native_regions=len(spans),
        decoder=tool_before, policy=policy_before, checker=checker_before,
        functions=function_rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime-report', required=True, type=Path)
    parser.add_argument('--candidate-bytes', type=int)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    raw = args.runtime_report.read_bytes()
    report = json.loads(raw)
    result = prove(report['executable'], report['physical_binding']['symbols'],
                   candidate_bytes=args.candidate_bytes)
    require(args.runtime_report.read_bytes() == raw, 'runtime report changed')
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
    print(json.dumps({key: result[key] for key in ('status', 'candidate_only',
        'maximum_stack_bytes', 'required_stack_bytes', 'reachable_functions', 'reachable_instructions')}))


if __name__ == '__main__':
    main()
