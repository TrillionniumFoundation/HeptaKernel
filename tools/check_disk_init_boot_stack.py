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
STOP_KINDS = ('original-direct-stop-report-v1', 'hia-stop-start-v1')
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
    def __init__(self, instructions, spans, symbols, terminal, limit):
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
        self.arithmetic_trap_sites = set()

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
        if mode == 'native':
            lower, upper = self._span(start)
            first = self.instructions.get(start)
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
            regions = ((start, boundary),
                       (self.symbols['fatal_status'], self.symbols['halt_forever'] + 4))
        else:
            raise ProofError('unknown assembly entry mode')
        # RSP origin is 16-byte aligned at boot entry, and 8 mod 16 after CALL.
        origin_modulo = 0 if mode == 'boot' else 8
        todo = [(start, 0, None, None)]
        states, calls, maximum, chain, returns = {}, [], 0, [start], 0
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
                if op == 'call':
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
            elif op == 'push':
                register = push_pop_register(instruction, True)
                require(register != 'rbp' or (mode == 'native' and address == start and bp is None),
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
                require(mode == 'boot' and address == self.symbols['halt_forever'] + 1 and instruction.raw == b'\xf4',
                        'unmodeled halt path')
            elif op == 'rep':
                require(args in ('movs QWORD PTR es:[rdi],QWORD PTR ds:[rsi]',
                                 'stos QWORD PTR es:[rdi],rax',
                                 'stos BYTE PTR es:[rdi],al',
                                 'movs BYTE PTR es:[rdi],BYTE PTR ds:[rsi]'),
                        'unmodeled repeated instruction')
            elif op == 'xchg':
                require(args == 'ax,ax' and instruction.raw == b'\x66\x90', 'unmodeled register exchange')
            elif op == 'cs':
                require(args.startswith('nop '), 'unsupported segment-prefixed instruction')
            elif op in ('div', 'not'):
                # Only these exact register encodings are emitted by the locked
                # unsigned Core lowering. DIV writes RAX/RDX, NOT writes RAX;
                # neither changes RSP, RBP, R12 or accesses memory. This is a
                # stack-effect model, not a proof that DIV cannot raise #DE.
                require(mode == 'native' and (
                    (op == 'div' and args == 'rcx' and instruction.raw == b'\x48\xf7\xf1') or
                    (op == 'not' and args == 'rax' and instruction.raw == b'\x48\xf7\xd0')),
                    'unsupported arithmetic encoding or operand')
                if op == 'div':
                    self.arithmetic_trap_sites.add(address)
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
                    require(mode == 'native' and address == start + 1 and op == 'mov' and args == 'rbp,rsp' and debt == 8,
                            'unmodeled frame pointer mutation')
                    bp = debt
                elif op not in READ_ONLY and destination in R12_NAMES:
                    require(mode == 'boot' and op == 'mov' and args == 'r12,rsp' and
                            address == self.symbols['stop_report_arguments_site'] + 2,
                            'callee can clobber the fail-stop saved stack pointer')
                    r12 = debt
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
        result = dict(start=start, mode=mode, bytes=maximum, chain=chain,
                      instructions=len(states), return_sites=returns, calls=calls)
        self.active.remove(key)
        self.functions[key] = result
        return result


def bootstrap_prefix(symbols):
    """Exact 32-bit bootstrap: no stack accesses; CLI precedes its far jumps."""
    u32 = lambda value: struct.pack('<I', value)
    value = bytearray.fromhex('fa fc a3')
    value += u32(symbols['boot_request']) + bytes.fromhex('89 1d') + u32(symbols['boot_request'] + 8)
    value += bytes.fromhex('0f 01 15') + u32(symbols['gdt_ptr'])
    value += b'\xea' + u32(symbols['protected32']) + bytes.fromhex('08 00')
    require(symbols['_start'] + len(value) == symbols['protected32'], 'protected32 entry moved')
    value += bytes.fromhex('66 b8 10 00 8e d8 8e c0 8e d0 bc') + u32(symbols['boot_top'])
    value += b'\xb8' + u32(symbols['pdpt']) + bytes.fromhex('83 c8 07 a3') + u32(symbols['pml4'])
    value += bytes.fromhex('83 e0 fb a3') + u32(symbols['pml4'] + 256 * 8)
    value += b'\xb8' + u32(symbols['kernel_pd']) + bytes.fromhex('83 c8 07 a3') + u32(symbols['pdpt'])
    value += b'\xbf' + u32(symbols['kernel_pd'])
    value += bytes.fromhex('b8 83 00 00 00 b9 00 02 00 00 89 07 05 00 00 20 00 83 c7 08 e2 f4')
    value += bytes.fromhex('0f 20 e0 25 ff ef de ff 83 c8 20 0f 22 e0 b8') + u32(symbols['pml4'])
    value += bytes.fromhex('0f 22 d8 b9 80 00 00 c0 0f 32 0d 00 09 00 00 0f 30 0f 20 c0 0d 00 00 01 80 0f 22 c0 ea')
    value += u32(symbols['long64']) + bytes.fromhex('18 00')
    require(symbols['_start'] + len(value) == symbols['long64'], 'long64 entry moved')
    return bytes(value)



def bind_stop_envelope(images, symbols, expected_stop_kind=STOP_KINDS[0]):
    """Bind the complete fatal transport without inferring a caller profile.

    Physical roots, original object admission and transitive stack use remain
    independent obligations. Both image symbol tables and every byte from CLI
    through the unconditional halt must agree with the explicitly chosen path.
    """
    require(expected_stop_kind in STOP_KINDS, 'unsupported explicit stop kind')
    coordinated = expected_stop_kind == STOP_KINDS[1]
    target = 'native_disk_init_stop_start' if coordinated else 'native_disk_init_stop_report'
    required = {'fatal_status', 'runtime_state', 'stop_report_state',
        'stop_report_arguments_site', 'stop_report_call_site', 'stop_report_call_return',
        'stop_report_restore_return', 'halt_forever', target, 'native_disk_init_stop_report'}
    required.update(('exec_fetch_context', 'stop_start_arguments_site') if coordinated
                    else ('stop_report_count_site',))
    require(required <= set(symbols), 'missing explicitly selected stop symbols')
    require(len(images) == 2, 'stop envelope requires both loaded images')
    for image in images:
        require(required <= set(image['symbols']), 'loaded image omits stop symbols')
        require(all(image['symbols'][name]['value'] == symbols[name] for name in required),
                'stop symbol differs from loaded image')
    if coordinated:
        require(symbols['exec_fetch_context'] == symbols['runtime_state'],
                'stop runtime root does not begin at original runtime state')
    base = symbols['fatal_status']
    code, parts = bytearray(), {}
    def emit(name, raw, **extra):
        require(name not in parts, 'duplicate stop envelope part')
        parts[name] = dict(address=base + len(code), bytes=len(raw), hex=bytes(raw).hex(), **extra)
        code.extend(raw)
    def relative(name, opcode, address, suffix=b''):
        following = base + len(code) + len(opcode) + 4 + len(suffix)
        displacement = address - following
        require(-(1 << 31) <= displacement < 1 << 31, 'stop target outside rel32 range')
        emit(name, opcode + struct.pack('<i', displacement) + suffix, target=address)
    emit('disable_interrupts', b'\xfa')
    if not coordinated:
        relative('status_publication', bytes.fromhex('48 89 05'), symbols['runtime_state'] + 24)
        relative('stopped_publication', bytes.fromhex('48 c7 05'), symbols['runtime_state'] + 120,
                 struct.pack('<I', 1))
        require(base + len(code) == symbols['stop_report_count_site'], 'stop count label changed')
        relative('count_publication', bytes.fromhex('48 ff 05'), symbols['stop_report_state'])
    require(base + len(code) == symbols['stop_report_arguments_site'], 'stop alignment label changed')
    emit('save_r12', bytes.fromhex('41 54'))
    emit('save_rsp', bytes.fromhex('49 89 e4'))
    emit('align_rsp', bytes.fromhex('48 83 e4 f0'))
    if coordinated:
        require(base + len(code) == symbols['stop_start_arguments_site'], 'stop native argument label changed')
        emit('status_scalar', bytes.fromhex('49 89 c0'))
        relative('runtime_root', bytes.fromhex('48 8d 3d'), symbols['exec_fetch_context'])
        emit('runtime_bytes', b'\xbe' + struct.pack('<I', 512))
        relative('observation_root', bytes.fromhex('48 8d 15'), symbols['stop_report_state'])
        emit('observation_bytes', b'\xb9' + struct.pack('<I', 16))
        argument_site = symbols['stop_start_arguments_site']
    else:
        relative('phase_scalar', bytes.fromhex('48 8b 3d'), symbols['runtime_state'] + 16)
        relative('saved_status_scalar', bytes.fromhex('48 8b 35'), symbols['runtime_state'] + 24)
        argument_site = symbols['stop_report_arguments_site'] + 9
    require(base + len(code) == symbols['stop_report_call_site'], 'stop call label changed')
    relative('native_call', b'\xe8', symbols[target])
    require(base + len(code) == symbols['stop_report_call_return'], 'stop call-return label changed')
    if not coordinated:
        relative('result_publication', bytes.fromhex('48 89 05'), symbols['stop_report_state'] + 8)
    emit('restore_rsp', bytes.fromhex('4c 89 e4'))
    emit('restore_r12', bytes.fromhex('41 5c'))
    require(base + len(code) == symbols['stop_report_restore_return'] == symbols['halt_forever'],
            'stop restoration does not reach unconditional halt')
    emit('halt', bytes.fromhex('fa f4 eb fc'))
    require(len(code) == (51 if coordinated else 70), 'unexpected stop envelope size')
    for image in images:
        section = image['sections']['.text']
        at = base - section['address']
        require(at >= 0 and at + len(code) <= len(section['data']) and
                section['data'][at:at + len(code)] == bytes(code), 'stop envelope byte binding failed')
    return dict(kind=expected_stop_kind, native_export=target,
        original_stop_report_export='native_disk_init_stop_report',
        site=base, end=base + len(code), bytes=len(code), hex=bytes(code).hex(), sha256=sha(bytes(code)),
        parts=parts, symbols={name:symbols[name] for name in sorted(required)},
        argument_site=argument_site, call_site=symbols['stop_report_call_site'],
        call_return=symbols['stop_report_call_return'], restore_return=symbols['stop_report_restore_return'],
        root_bytes=[512, 16] if coordinated else [], machine_argument_words=5 if coordinated else 2,
        phase_bits=64, status_bits=64, native_result_bits=64,
        original_status_preserved_before_call=True, full_rax_transported_to_r8=coordinated,
        interrupts_disabled_before_call=True, call_stack_alignment=16,
        saved_r12_bytes=8, maximum_alignment_padding_bytes=8,
        original_rsp_and_r12_restored=True, every_native_result_leads_to_halt=True,
        runtime_status_and_stop_owned_by_hia=coordinated,
        observation_count_and_result_owned_by_hia=coordinated,
        assembly_state_publications=not coordinated,
        full_two_image_instruction_binding=True)

def prove(executable, symbols, *, candidate_bytes=None, expected_stop_kind=STOP_KINDS[0]):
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
        'syscall_callback', 'fatal_status', 'halt_forever', 'stop_report_arguments_site',
        'stop_report_restore_return', 'enter_call_site', 'initial_frame', 'user_context',
        '__kernel_start', '__kernel_end')
    if 'boot_flow_end' in symbols:
        require('invoke_parser' not in symbols, 'ambiguous assembly parser boundary')
        require(symbols['boot_flow_end'] == symbols['syscall_callback'],
                'native-fetch boot flow must end exactly at the syscall callback')
        symbol_names += ('boot_flow_end',)
        assembly_flow = 'native-exec-fetch-v1'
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
    prefix = bootstrap_prefix(symbols)
    require(take(symbols['_start'], len(prefix)) == prefix, 'unmodeled 32-bit bootstrap')
    long_prefix = bytes.fromhex('66 b8 10 00 8e d8 8e c0 8e d0 48 8d 25')
    long_prefix += struct.pack('<i', symbols['boot_top'] - (symbols['long64'] + len(long_prefix) + 4))
    require(take(symbols['long64'], len(long_prefix)) == long_prefix, 'unmodeled initial RSP setup')
    require(take(symbols['halt_forever'], 4) == bytes.fromhex('fa f4 eb fc'), 'fail-stop terminal changed')
    stop_binding = bind_stop_envelope(parsed_images, symbols, expected_stop_kind)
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
    enter_arguments = symbols['enter_call_site'] - 7
    enter_lea = bytes.fromhex('48 8d 3d') + struct.pack('<i', symbols['initial_frame'] - symbols['enter_call_site'])
    require(take(enter_arguments, 7) == enter_lea, 'unbound boot user-frame argument')
    spans.sort()
    require(all(left[1] <= right[0] for left, right in zip(spans, spans[1:])), 'overlapping native code spans')
    require(spans[0][0] >= symbols['halt_forever'] + 4, 'native spans overlap boot assembly')
    objdump = Path(shutil.which('objdump') or '').resolve()
    require(objdump.is_file(), 'objdump unavailable')
    tool_before = identity(objdump)
    # Decode one complete 64-bit suffix; branch reachability selects the proof
    # domain. 32-bit bytes are handled only by the exact prefix binding above.
    start = symbols['long64']
    instructions = decode(take(start, text_base + len(text) - start), start, objdump)
    analyzer = Analyzer(instructions, spans, symbols, terminal, wanted)
    root = analyzer.function(start + len(long_prefix), 'boot')
    require(analyzer.handoff_sites == {terminal}, 'user handoff was not reached by boot graph')
    require(enter_arguments in analyzer.decoded_reachable and symbols['enter_call_site'] in analyzer.decoded_reachable,
            'bound user-frame argument is not reached by boot graph')
    for address in analyzer.decoded_reachable:
        instruction = instructions[address]
        if instruction.operation in ('jmp', *CONDITIONAL):
            require(direct_target(instruction) != symbols['enter_call_site'],
                    'user handoff call can bypass its bound frame argument')
    enter_calls = [call for row in analyzer.functions.values() for call in row['calls']
                   if enter_region[0] <= call['target'] < enter_region[1] and
                   not enter_region[0] <= call['address'] < enter_region[1]]
    require(len(enter_calls) == 1 and enter_calls[0]['address'] == symbols['enter_call_site'] and
            enter_calls[0]['target'] == enter_export, 'user handoff has an unbound external caller')
    stop_calls = [call for row in analyzer.functions.values() for call in row['calls']
                  if call['address'] == symbols['stop_report_call_site']]
    require(len(stop_calls) == 1 and stop_calls[0]['target'] == symbols[stop_binding['native_export']] and
            stop_calls[0]['caller_debt'] == 16, 'boot stop envelope has an unexpected native call')
    require((symbols['native_disk_init_stop_report'], 'native') in analyzer.functions,
            'boot stop path does not reach the original reporter')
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
        assembly_boot_flow=assembly_flow, expected_stop_kind=expected_stop_kind,
        fatal_path_kind=stop_binding['kind'], stop_binding=stop_binding,
        fatal_root_call=dict(stop_calls[0], target_name=stop_binding['native_export']),
        original_stop_report_reachable=True,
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
        bootstrap_32bit_stack_accesses=0, bootstrap_prefix_sha256=sha(prefix),
        enter_user_handoff=dict(address=terminal, complete_object_text_sha256=ENTER_TEXT_SHA256,
            tail_hex=ENTER_TAIL.hex(), external_frame_bytes=160, terminal_for_boot_stack=True,
            frame_address=symbols['initial_frame'], argument_site=enter_arguments,
            argument_hex=enter_lea.hex(), frame_disjoint_from_boot_stack=True,
            single_bound_external_call=True, argument_cannot_be_bypassed=True),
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
    parser.add_argument('--stop-kind', choices=STOP_KINDS, default=STOP_KINDS[0])
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    raw = args.runtime_report.read_bytes()
    report = json.loads(raw)
    result = prove(report['executable'], report['physical_binding']['symbols'],
                   candidate_bytes=args.candidate_bytes, expected_stop_kind=args.stop_kind)
    require(args.runtime_report.read_bytes() == raw, 'runtime report changed')
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + '\n')
    print(json.dumps({key: result[key] for key in ('status', 'candidate_only',
        'maximum_stack_bytes', 'required_stack_bytes', 'reachable_functions', 'reachable_instructions')}))


if __name__ == '__main__':
    main()
