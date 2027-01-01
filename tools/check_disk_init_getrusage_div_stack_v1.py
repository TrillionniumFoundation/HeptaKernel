#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact DIV RCX / NOT RAX extension of the complete retained stack-debt analysis."""
from __future__ import annotations
import hashlib, inspect, sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit("Division stack proof requires assertions")
import check_disk_init_boot_stack as original
ProofError=original.ProofError
require=original.require
ENTER_TAIL=original.ENTER_TAIL
CONDITIONAL=original.CONDITIONAL
direct_target=original.direct_target
push_pop_register=original.push_pop_register
ORDINARY=original.ORDINARY
READ_ONLY=original.READ_ONLY
SP_NAMES=original.SP_NAMES
BP_NAMES=original.BP_NAMES
R12_NAMES=original.R12_NAMES
_frame_access=original._frame_access
immediate=original.immediate
ORIGINAL_SHA256='5a91d2da50399ad05544a6dc4bb3982d6e9255ecf958be374f3b9f6fe840b0bb'
INSERT="            elif op == 'div':\n                require(args == 'rcx' and instruction.raw == bytes.fromhex('48 f7 f1'),\n                        'unmodeled division width or operand')\n                # DIV r/m64 writes RAX/RDX, flags; this exact register form\n                # neither addresses memory nor modifies RSP/RBP/R12.\n                self.division_sites.add(address)\n            elif op == 'not':\n                require(args == 'rax' and instruction.raw == bytes.fromhex('48 f7 d0'),\n                        'unmodeled complement width or operand')\n                # This exact register form writes RAX only, never memory\n                # or the tracked RSP/RBP/R12 stack state.\n                self.complement_sites.add(address)\n"

def derivation():
    path=Path(original.__file__).resolve()
    assert hashlib.sha256(path.read_bytes()).hexdigest()==ORIGINAL_SHA256
    current=inspect.getsource(Analyzer.function)
    assert current.count(INSERT)==1
    assert current.replace(INSERT,"")==inspect.getsource(original.Analyzer.function)
    return dict(original_source=str(path),original_sha256=ORIGINAL_SHA256,
        complete_predecessor_function_reverse_bound=True,added_instructions=["div rcx","not rax"],
        exact_encodings=["48f7f1","48f7d0"],stack_register_mutations=False,memory_operand=False,
        implicit_written_registers=["rax","rdx"],stack_policy_changed=False)

class Analyzer(original.Analyzer):
    def __init__(self,*args,**kwargs):
        derivation()
        super().__init__(*args,**kwargs)
        self.division_sites=set()
        self.complement_sites=set()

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
            elif op == 'div':
                require(args == 'rcx' and instruction.raw == bytes.fromhex('48 f7 f1'),
                        'unmodeled division width or operand')
                # DIV r/m64 writes RAX/RDX, flags; this exact register form
                # neither addresses memory nor modifies RSP/RBP/R12.
                self.division_sites.add(address)
            elif op == 'not':
                require(args == 'rax' and instruction.raw == bytes.fromhex('48 f7 d0'),
                        'unmodeled complement width or operand')
                # This exact register form writes RAX only, never memory
                # or the tracked RSP/RBP/R12 stack state.
                self.complement_sites.add(address)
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

