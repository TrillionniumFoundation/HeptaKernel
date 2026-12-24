#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact isolated extension: original path-sensitive stack proof plus one CAS."""
import inspect,hashlib
from pathlib import Path
from check_disk_init_boot_stack import (
    Analyzer as Base, require, ProofError, direct_target, push_pop_register,
    immediate, _frame_access, CONDITIONAL, ORDINARY, READ_ONLY, SP_NAMES,
    BP_NAMES, R12_NAMES, ENTER_TAIL)

CAS_ADDITION = "            elif op == 'lock':\n                # Only the fully decoded original Kernel atomic CAS form.\n                # No RSP/RBP destination or memory addressing; RAX/flags are\n                # changed, so normal path-sensitive branches remain mandatory.\n                require(instruction.raw == b'\\xf0\\x48\\x0f\\xb1\\x0a' and\n                        args == 'cmpxchg QWORD PTR [rdx],rcx',\n                        'unmodeled atomic stack effect')\n                _frame_access(instruction, debt, bp)\n"

class AtomicAnalyzer(Base):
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
            elif op == 'lock':
                # Only the fully decoded original Kernel atomic CAS form.
                # No RSP/RBP destination or memory addressing; RAX/flags are
                # changed, so normal path-sensitive branches remain mandatory.
                require(instruction.raw == b'\xf0\x48\x0f\xb1\x0a' and
                        args == 'cmpxchg QWORD PTR [rdx],rcx',
                        'unmodeled atomic stack effect')
                _frame_access(instruction, debt, bp)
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
                      instructions=len(states), return_sites=returns, calls=calls)
        self.active.remove(key)
        self.functions[key] = result
        return result

def verify_exact_extension():
    prior=inspect.getsource(Base.function)
    current=inspect.getsource(AtomicAnalyzer.function)
    assert hashlib.sha256(Path(inspect.getsourcefile(Base)).read_bytes()).hexdigest()==(
        '5a91d2da50399ad05544a6dc4bb3982d6e9255ecf958be374f3b9f6fe840b0bb')
    assert current.count(CAS_ADDITION)==1
    assert current.replace(CAS_ADDITION,'')==prior
    return True

def atomic_controls():
    """Decode actual byte streams and require specific stack-engine refusal."""
    import shutil
    from check_disk_init_boot_stack import decode
    objdump=Path(shutil.which('objdump')).resolve()
    prefix=bytes.fromhex('55 48 89 e5')
    suffix=bytes.fromhex('c9 c3')
    controls=(
        ('exact-cas','f0 48 0f b1 0a',None),
        ('wrong-opcode-lock-xadd','f0 48 0f c1 0a','unmodeled atomic stack effect'),
        ('wrong-address-rbx','f0 48 0f b1 0b','unmodeled atomic stack effect'),
        ('wrong-address-rsp','f0 48 0f b1 0c 24','unmodeled atomic stack effect'),
        ('extra-stack-pointer-mutation','f0 48 0f b1 0a 48 ff c4','unmodeled stack pointer mutation'))
    rows=[]
    for name,op,expected in controls:
        raw=prefix+bytes.fromhex(op)+suffix
        instructions=decode(raw,0x1000,objdump)
        engine=AtomicAnalyzer(instructions,[(0x1000,0x1000+len(raw))],{},-1,65536)
        try:
            result=engine.function(0x1000)
        except ProofError as e:
            assert expected and expected in str(e),(name,e)
            rows.append((name,'REFUSED'))
        else:
            assert expected is None and result['bytes']==8 and result['return_sites']==1
            rows.append((name,'PASS'))
    return rows

if __name__=='__main__':
    assert verify_exact_extension()
    print(atomic_controls())
