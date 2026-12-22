#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Saved-disassembly stack proof for isolated directory-owner native roots.

No subprocess, compilation or guest execution occurs here. The caller retains
the exact objdump command/tool/streams/status separately. Complete native text
is byte-bound to the saved stream; the instruction subset and reachable graph
are checked here. The default capacity margin is additive, not an estimate.

Analyzer and its helpers retain published check_disk_init_boot_stack.py
Git blob3e004de7f26ae8065127308f2f819b9c1e48f209 verbatim except adding its
existing per-instruction states to the result (one invertible report-only site).
The ELF reader is retained verbatim from virtio_blk_legacy_support.py
Git blob18c7dcabc9fbd29844ea570496ee3b1d55f5159e.
"""
from __future__ import annotations
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import struct
import sys
if sys.flags.optimize or not __debug__:
    raise SystemExit('Directory guest stack proof requires assertions')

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


@dataclass(frozen=True)
class Instruction:
    address: int
    raw: bytes
    operation: str
    operands: str

    @property
    def following(self):
        return self.address + len(self.raw)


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
                      instructions=len(states), return_sites=returns, calls=calls,
                      states=tuple((address, *states[address]) for address in sorted(states)))
        self.active.remove(key)
        self.functions[key] = result
        return result


def elf(raw):
    """Read retained ELF32/64 artifacts without executing their contents."""
    assert raw[:4] == b'\x7fELF' and raw[5:7] == b'\x01\x01'
    bits = {1: 32, 2: 64}[raw[4]]
    kind, machine = struct.unpack_from('<HH', raw, 16)
    entry = struct.unpack_from('<Q' if bits == 64 else '<I', raw, 24)[0]
    if bits == 64:
        assert machine == 62
        phoff, shoff = struct.unpack_from('<QQ', raw, 32)
        phentsize, phnum, shentsize, shnum, shstr = struct.unpack_from('<5H', raw, 54)
        assert shentsize == 64
        format_sh, format_sym = '<IIQQQQIIQQ', '<IBBHQQ'
    else:
        assert machine == 3
        phoff, shoff = struct.unpack_from('<II', raw, 28)
        phentsize, phnum, shentsize, shnum, shstr = struct.unpack_from('<5H', raw, 42)
        assert shentsize == 40
        format_sh, format_sym = '<10I', '<IIIBBH'
    assert shnum and shstr < shnum and shoff + shentsize * shnum <= len(raw)
    rows = [struct.unpack_from(format_sh, raw, shoff + i * shentsize) for i in range(shnum)]
    string_row = rows[shstr]
    strings = raw[string_row[4]:string_row[4] + string_row[5]]
    sections, indexed = {}, []
    for index, row in enumerate(rows):
        name = strings[row[0]:].split(b'\0', 1)[0].decode()
        assert name not in sections
        if row[1] != 8:
            assert row[4] + row[5] <= len(raw)
        section = dict(name=name, index=index, type=row[1], flags=row[2], address=row[3],
                       offset=row[4], size=row[5], link=row[6], info=row[7],
                       alignment=row[8], stride=row[9],
                       data=b'' if row[1] == 8 else raw[row[4]:row[4] + row[5]])
        sections[name] = section
        indexed.append(section)
    symbols = {}
    for section in indexed:
        if section['type'] != 2:
            continue
        strings = indexed[section['link']]['data']
        assert section['stride'] == struct.calcsize(format_sym)
        for offset in range(0, section['size'], section['stride']):
            row = struct.unpack_from(format_sym, section['data'], offset)
            if bits == 64:
                name_at, info, other, shndx, value, size = row
            else:
                name_at, value, size, info, other, shndx = row
            name = strings[name_at:].split(b'\0', 1)[0].decode()
            if name:
                assert name not in symbols, name
                symbols[name] = dict(name=name, info=info, other=other, section=shndx,
                                     value=value, size=size)
    segments = []
    for index in range(phnum):
        assert phentsize == (56 if bits == 64 else 32)
        row = struct.unpack_from('<IIQQQQQQ' if bits == 64 else '<8I',
                                 raw, phoff + index * phentsize)
        if bits == 64:
            type_, flags, offset, virtual, physical, filesz, memsz, align = row
        else:
            type_, offset, virtual, physical, filesz, memsz, flags, align = row
        assert filesz <= memsz and offset + filesz <= len(raw)
        segments.append(dict(type=type_, flags=flags, offset=offset, address=virtual,
                             physical=physical, file_bytes=filesz, memory_bytes=memsz, alignment=align))
    return dict(bits=bits, kind=kind, machine=machine, entry=entry, sections=sections,
                symbols=symbols, segments=segments)




OWNER_ROOTS = ('native_ext2_dir_fd_init', 'native_ext2_dir_fd_open',
               'native_ext2_dir_fd_dispatch', 'native_ext2_snapshot')

def saved_decode(stdout, raw, base):
    """Consume saved objdump -d -w -z -M intel --insn-width=16 output."""
    require(isinstance(stdout,str) and 'file format elf64-x86-64' in stdout,
            'saved decoder is not ELF64 x86-64 objdump output')
    cursor, result, high = base, {}, base+len(raw)
    for line in stdout.splitlines():
        match=re.match(r'^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}[ \t]+)+)(.*)$',line)
        if not match: continue
        address,octets=int(match[1],16),bytes.fromhex(match[2])
        if address<base:
            require(address+len(octets)<=base,'instruction straddles native start')
            continue
        if address>=high: continue
        require(address==cursor and 0<len(octets)<=15,
                'saved decoder skipped, duplicated or oversized native instruction')
        require(address+len(octets)<=high,'instruction straddles native end')
        require(raw[address-base:address-base+len(octets)]==octets,
                'saved decoder bytes disagree with complete ELF text')
        rendered=match[3].split('#',1)[0].strip();parts=rendered.split(None,1)
        require(parts and '(bad)' not in rendered and parts[0]!='.byte',
                'saved decoder could not decode native instruction')
        result[address]=Instruction(address,octets,parts[0],parts[1] if len(parts)==2 else '')
        cursor+=len(octets)
    require(cursor==high,'saved decoder did not cover complete native text')
    return result

def _text_extent(image,low,high):
    require(type(low) is int and type(high) is int and 0<=low<high,'invalid native extent')
    matches=[s for s in image['sections'].values() if s['type']==1 and s['flags']&4
             and s['address']<=low<high<=s['address']+s['size']]
    require(len(matches)==1,'native text is not in one exact executable section')
    section=matches[0];offset=low-section['address']
    return section,section['data'][offset:offset+high-low]

def _address(image,value):
    if isinstance(value,str):
        require(value in image['symbols'],'missing native root/boundary: '+value)
        row=image['symbols'][value]
        require(row['section']!=0,'undefined native root/boundary: '+value)
        return row['value']
    require(type(value) is int and value>=0,'invalid explicit diagnostic address')
    return value

def _local_record(function,instructions):
    states={r[0]:tuple(r[1:]) for r in function['states']}
    accesses,events=[],[]
    for address,(debt,bp,r12) in sorted(states.items()):
        ins=instructions[address];op,args=ins.operation,ins.operands
        following=states.get(ins.following)
        if op in ('push','pushf','pop','leave','ret','call') or (
                following is not None and following[:2]!=(debt,bp)):
            events.append(dict(address=address,hex=ins.raw.hex(),operation=op,operands=args,
                before_rsp_debt=debt,before_rbp_debt=bp,
                next_rsp_debt=following[0] if following else None,
                next_rbp_debt=following[1] if following else None))
        if op in ('push','pushf','call'):
            accesses.append(dict(address=address,kind='implicit-write',deepest_byte=debt+8,bytes=8))
        elif op=='pop':
            accesses.append(dict(address=address,kind='implicit-read',deepest_byte=debt,bytes=8))
        elif op=='leave':
            require(bp is not None,'leave without proven frame')
            accesses.append(dict(address=address,kind='frame-read',deepest_byte=bp,bytes=8))
        for expression in re.findall(r'\[([^\]]+)\]',args):
            if not re.search(r'\b(?:rsp|esp|sp|rbp|ebp|bp)\b',expression): continue
            m=re.fullmatch(r'(rsp|rbp)(?:([+-])(0x[0-9a-f]+))?',expression)
            require(m is not None,'unknown stack operand')
            base=debt if m[1]=='rsp' else bp
            require(base is not None,'unbound stack operand')
            displacement=int(m[3],16)*(1 if m[2]=='+' else -1) if m[2] else 0
            lower=base-displacement
            if op=='lea': width=0
            else:
                w=re.search(r'(BYTE|WORD|DWORD|QWORD) PTR \['+re.escape(expression)+r'\]',args)
                require(w is not None,'unknown stack access width')
                width={'BYTE':1,'WORD':2,'DWORD':4,'QWORD':8}[w[1]]
            accesses.append(dict(address=address,kind='explicit-reference',deepest_byte=lower,bytes=width))
    result=dict(function)
    result.update(local_reserved_bytes=max((s[0] for s in states.values()),default=0),
        lowest_stack_reference_debt=max((r['deepest_byte'] for r in accesses),default=0),
        stack_events=events,stack_references=accesses)
    return result

def prove(elf_path,objdump_path,roots=OWNER_ROOTS,*,
          native_start='__native_text_start',native_end='__native_text_end',
          capacity=262144,caller_debt=24,guard_bytes=64,reserve=4096,
          capacity_multiple=1,allow_shared_object=False):
    """Prove native CFG/calls; objdump_path is saved stdout, never an executable.

    caller_debt is the fixture's independently byte-bound entry debt including
    this root's return address. Its proof remains the fixture owner's obligation.
    capacity_multiple is optional extra policy margin, never a substitute graph.
    """
    paths=[Path(elf_path).resolve(),Path(objdump_path).resolve(),Path(__file__).resolve()]
    before=[p.read_bytes() for p in paths]
    require(len(set(paths))==3,'aliased proof inputs')
    require(all(type(x) is int and x>=0 for x in
                (capacity,caller_debt,guard_bytes,reserve,capacity_multiple)),'invalid stack policy')
    require(capacity>0 and caller_debt%8==0 and capacity_multiple>=1,'invalid stack extent policy')
    image=elf(before[0])
    require(image['bits']==64 and image['machine']==62,'not x86-64 ELF')
    require(image['kind']==2 or (allow_shared_object and image['kind']==3),
            'nonexecutable input requires explicit shared-object diagnostic mode')
    low,high=_address(image,native_start),_address(image,native_end)
    section,native=_text_extent(image,low,high)
    instructions=saved_decode(before[1].decode('utf-8'),native,low)
    require(roots and len(set(roots))==len(roots),'empty or duplicate native roots')
    actual={name:_address(image,name) for name in roots}
    require(all(low<=p<high for p in actual.values()),'root outside bound native text')
    analyzer=Analyzer(instructions,[(low,high)],{},None,capacity)
    root_reports={name:analyzer.function(address) for name,address in actual.items()}
    peak_name=max(root_reports,key=lambda n:root_reports[n]['bytes'])
    native_peak=root_reports[peak_name]['bytes'];absolute_peak=caller_debt+native_peak
    required=absolute_peak*capacity_multiple+guard_bytes+reserve
    require(absolute_peak<=capacity,'actual derived stack extent exceeds capacity')
    require(required<=capacity,'derived stack plus explicit guard/reserve exceeds capacity')
    functions=[_local_record(v,instructions) for _,v in sorted(analyzer.functions.items())]
    named={row['value']:name for name,row in image['symbols'].items() if row['section']}
    chain=[dict(address=p,name=named.get(p,'internal_'+hex(p)))
           for p in root_reports[peak_name]['chain']]
    identities=[dict(path=str(p),bytes=len(raw),sha256=sha(raw))
                for p,raw in zip(paths,before)]
    require(all(p.read_bytes()==raw for p,raw in zip(paths,before)),
            'proof input changed during complete final readback')
    return dict(schema='heptakernel.ext2-dir-fd-owner-guest-stack.v1',status='PASS',
        inputs=identities,native_text=dict(section=section['name'],start=low,end=high,
            bytes=len(native),sha256=sha(native),decoded_instructions=len(instructions)),
        roots={n:dict(address=actual[n],bytes=r['bytes'],chain=r['chain'],
                      normal_return_sites=r['return_sites']) for n,r in root_reports.items()},
        functions=functions,function_count=len(functions),
        reachable_instructions=len(analyzer.decoded_reachable),
        normal_returns_balanced=True,recursive_calls=False,unknown_stack_changes=False,
        ud2_sites=sorted(analyzer.trap_sites),handoff_sites=sorted(analyzer.handoff_sites),
        maximum_root=peak_name,maximum_chain=chain,native_chain_bytes=native_peak,
        fixture_entry_debt=caller_debt,actual_stack_peak=absolute_peak,
        reserve_bytes=reserve,guard_bytes=guard_bytes,capacity=capacity,
        optional_capacity_multiple=capacity_multiple,required_with_margin=required,
        fixture_debt_requires_separate_actual_transport_binding=True,
        all_owner_snapshot_roots=tuple(roots)==OWNER_ROOTS,
        shared_object_diagnostic=image['kind']==3,
        full_input_reread=True,new_compilations=0,new_native_executions=0,new_guest_boots=0,
        scope='Saved actual decoder stream and exact ELF reachable stack proof only; '
              'not native admission, arbitrary pointer safety, fault/IRQ stack sizing, '
              'or a guest execution result.')
