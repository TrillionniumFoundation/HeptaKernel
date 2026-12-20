#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent stack proof for the isolated normal task-pair fixture.

No disk-init proof, compiler, lock or profile is changed. The exact copied
native analyzer adds the exact stack-neutral Core-v8 NOT RAX and DIV RCX rules.
Assembly is independently traversed from actual hardware/boot entries.
"""
from __future__ import annotations
import ast, collections, hashlib, json, re, shutil, struct, subprocess, sys, tempfile
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import check_disk_init_boot_stack as stack
from check_disk_init_boot_stack import (require,ProofError,ENTER_TAIL,CONDITIONAL,ORDINARY,READ_ONLY,
    SP_NAMES,BP_NAMES,R12_NAMES,direct_target,push_pop_register,immediate,_frame_access)
from virtio_blk_legacy_support import elf,section_bytes_at
POLICY=ROOT/'compatibility/task-pair-rusage-normal-stack-abi.json'
SCHEMA='heptakernel.task-pair-rusage-normal-stack-proof.v1'

class NativeAnalyzer(stack.Analyzer):
    def __init__(self,*args,**kwargs):
        super().__init__(*args,**kwargs)
        self.arithmetic_trap_sites=set()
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
            elif op == "not":
                require(instruction.raw == bytes.fromhex("48f7d0") and args == "rax",
                        "unsupported Core-v8 unary register instruction")
            elif op == "div":
                require(mode == "native" and instruction.raw == bytes.fromhex("48f7f1") and args == "rcx",
                        "unsupported unsigned division encoding or operand")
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

def source_binding():
    policy=json.loads(POLICY.read_bytes());require(policy['schema']=='heptakernel.task-pair-rusage-normal-stack-abi.v1','stack policy schema')
    require(policy['budgets']==dict(boot=65536,fault=16384,syscall=262144,irq=262144),'fixed stack budgets changed')
    require((policy['minimum_capacity_multiple'],policy['additional_reserve_bytes'])==(3,4096),'stack margin changed')
    original=Path(stack.__file__).resolve();raw=original.read_bytes()
    require(stack.sha(raw)==policy['original_checker_sha256'],'original checker changed')
    def method(path,cls):
        source=path.read_text();tree=ast.parse(source)
        node=next(n for n in tree.body if isinstance(n,ast.ClassDef) and n.name==cls)
        fn=next(n for n in node.body if isinstance(n,ast.FunctionDef) and n.name=='function')
        return ''.join(source.splitlines(keepends=True)[fn.lineno-1:fn.end_lineno])
    old=method(original,'Analyzer');new=method(Path(__file__),'NativeAnalyzer')
    anchor='            elif op in ORDINARY:\n'
    added=('            elif op == "not":\n'
           '                require(instruction.raw == bytes.fromhex("48f7d0") and args == "rax",\n'
           '                        "unsupported Core-v8 unary register instruction")\n')
    division='            elif op == "div":\n                require(mode == "native" and instruction.raw == bytes.fromhex("48f7f1") and args == "rcx",\n                        "unsupported unsigned division encoding or operand")\n                self.arithmetic_trap_sites.add(address)\n'
    require(old.count(anchor)==1 and new==old.replace(anchor,added+division+anchor),'native analyzer differs beyond exact NOT RAX and DIV RCX rules')
    unsigned=ROOT/policy['unsigned_checker']
    require(stack.sha(unsigned.read_bytes())==policy['unsigned_checker_sha256'],'unsigned checker changed')
    require(policy['added_unsigned_division']==dict(bytes='48f7f1',operation='div',operands='rcx',stack_delta=0,
        memory_access=False,SP_BP_R12_untouched=True,may_trap=True),'division instruction contract changed')
    require(stack.sha(old.encode())==policy['original_native_function_sha256'],'original native method identity')
    require(stack.sha(new.encode())==policy['copied_native_function_sha256'],'new native method identity')
    require(policy['added_native_instruction']==dict(bytes='48f7d0',operation='not',operands='rax',stack_delta=0,
        memory_access=False,SP_BP_R12_untouched=True),'unexpected native instruction extension')
    return dict(checker=stack.identity(Path(__file__)),policy=stack.identity(POLICY),original_checker=stack.identity(original),
        exact_native_copy_with_two_stack_neutral_rules=True,unsigned_checker=stack.identity(unsigned),old_checker_or_policy_modified=False)

def decode32(raw,base,objdump):
    with tempfile.TemporaryDirectory(prefix='hepta-task-pair-32-') as tmp:
        path=Path(tmp)/'text.bin';path.write_bytes(raw)
        result=subprocess.run([str(objdump),'-D','-z','-w','-b','binary','-m','i386','-M','intel',
            '--insn-width=16','--adjust-vma='+str(base),str(path)],capture_output=True,check=True,text=True,timeout=60)
        require(not result.stderr.strip() and path.read_bytes()==raw,'32-bit decoder changed input or warned')
    cursor=base;out={}
    for line in result.stdout.splitlines():
        match=re.match(r'^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}[ \t]+)+)(.*)$',line)
        if not match:continue
        address=int(match[1],16);octets=bytes.fromhex(match[2]);rendered=match[3].split('#',1)[0].strip()
        require(address==cursor and 0<len(octets)<=15 and raw[address-base:address-base+len(octets)]==octets,'32-bit decoder coverage')
        parts=rendered.split(None,1);operation=parts[0];operands=parts[1] if len(parts)>1 else ''
        require('(bad)' not in rendered and operation!='.byte','invalid 32-bit instruction')
        out[address]=stack.Instruction(address,octets,operation,operands);cursor+=len(octets)
    require(cursor==base+len(raw),'incomplete 32-bit decode');return out

ASM_ORDINARY=frozenset(('mov','movabs','movzx','lea','xor','or','and','not','add','sub','inc','dec',
    'shr','shl','imul','cmp','test','btr','cld','cli','lgdt','lgdtd','lidt','ltr','str','sgdt','cpuid',
    'rdmsr','wrmsr','in','out','nop','rep','lods','cs'))
ASM_READONLY=frozenset(('cmp','test','out','lgdt','lgdtd','lidt','ltr','str','sgdt','nop','cs'))
JCC=frozenset(('je','jne','jb','jbe','ja','jae','jl','jle','jg','jge','js','jns','jo','jno','jp','jnp'))

class AssemblyAnalyzer:
    """Explicit call stacks and physical stack banks; no architecture execution."""
    def __init__(self,instructions,bits,symbols,banks,native,public_targets):
        self.instructions=instructions;self.bits=bits;self.symbols=symbols;self.banks=banks
        self.native=native;self.public_targets=public_targets
        self.word=bits//8;self.maximum={name:0 for name in banks};self.witness={};self.calls=[];self.resets=[]
        self.visited=set();self.returns=0;self.irets=0;self.halts=0;self.assembly_calls=[]

    def record(self,bank,debt,address,kind):
        require(bank in self.banks and 0<=debt<=self.banks[bank][1]-self.banks[bank][0],
            f'assembly stack extent exhausted at {address:#x}: {bank} {debt}')
        if debt>self.maximum[bank]:
            self.maximum[bank]=debt;self.witness[bank]=dict(address=address,kind=kind,bytes=debt)

    def destination(self,ins):
        raw=ins.raw
        if raw[:1] in (b'\xe0',b'\xe1',b'\xe2',b'\xe3'):
            require(len(raw)==2,'unsupported loop width');return ins.following+struct.unpack('<b',raw[1:])[0]
        if self.bits==32 and raw[:1]==b'\xea':
            require(len(raw)==7,'unsupported far jump width');return struct.unpack_from('<I',raw,1)[0]
        return direct_target(ins)

    def reset_target(self,ins):
        if self.bits==64:
            require(ins.raw[:3]==bytes.fromhex('488d25') and len(ins.raw)==7,'unsupported 64-bit stack reset')
            return ins.following+struct.unpack_from('<i',ins.raw,3)[0]
        require(ins.raw[:1]==b'\xbc' and len(ins.raw)==5,'unsupported 32-bit stack reset')
        return struct.unpack_from('<I',ins.raw,1)[0]

    def run(self,start,bank,debt,*,far_exit=None):
        todo=[(start,bank,debt,())];states={};root=start
        while todo:
            address,bank,debt,returns=todo.pop()
            ins=self.instructions.get(address);require(ins is not None,f'assembly control outside decoded text at {address:#x}')
            op,args=ins.operation,ins.operands;dest=args.split(',',1)[0]
            # A bound absolute reset is normalized before a CFG merge. No
            # instruction at that site can consume the discarded stack value.
            reset=op in ('lea','mov') and dest in ('rsp','esp')
            if reset:
                target=self.reset_target(ins);matches=[(name,top-target) for name,(bottom,top) in self.banks.items()
                    if target==top or (name=='irq' and target==top-160)]
                require(len(matches)==1,f'unbound stack reset {target:#x}')
                old=(bank,debt);bank,debt=matches[0]
                self.resets.append(dict(address=address,source_bank=old[0],target_bank=bank,target_debt=debt,target=target,
                    discarded_old_return_frames=len(returns)))
                # An absolute stack-root handoff cannot later RET through a
                # discarded caller frame. A new CALL may create a fresh one.
                returns=()
            state_key=(address,bank,returns)
            if state_key in states:
                require(states[state_key]==debt,f'inconsistent assembly stack merge at {address:#x}');continue
            states[state_key]=debt;self.visited.add(address)
            if bank!='uninitialized':self.record(bank,debt,address,'entry-or-flow')
            require(len(states)<250000,'unbounded assembly control graph')
            if op=='call':
                require(bank!='uninitialized','CALL before kernel stack establishment')
                target=self.destination(ins)
                if target in self.public_targets:
                    require(self.bits==64 and (self.banks[bank][1]-debt)%16==0,
                        f'unaligned actual native call at {address:#x}')
                    bound=self.native.function(target)
                    peak=debt+8+bound['bytes'];self.record(bank,peak,address,'native-call')
                    self.calls.append(dict(address=address,target=target,bank=bank,caller_debt=debt,
                        return_bytes=8,native_bytes=bound['bytes'],peak=peak))
                    todo.append((ins.following,bank,debt,returns));continue
                require(target in self.instructions,f'unknown assembly CALL target {target:#x}')
                require(target not in (frame[3] for frame in returns),f'recursive assembly CALL at {address:#x}')
                self.assembly_calls.append(dict(address=address,target=target,bank=bank,caller_debt=debt,return_bytes=self.word))
                self.record(bank,debt+self.word,address,'assembly-call')
                todo.append((target,bank,debt+self.word,returns+((ins.following,bank,debt,target),)));continue
            if op in ('jmp',*JCC,'loop','loope','loopne','jecxz','jrcxz'):
                target=self.destination(ins)
                if self.bits==32 and ins.raw[:1]==b'\xea':
                    selector=struct.unpack_from('<H',ins.raw,5)[0]
                    if target==far_exit:
                        require(selector==8 and not returns and bank=='boot' and debt==0,'unbalanced long-mode handoff')
                        continue
                    require(target==self.symbols['protected_entry'] and selector==0x18,'unexpected far transfer')
                todo.append((target,bank,debt,returns))
                if op=='jmp':continue
            elif op=='push':
                require(bank!='uninitialized','PUSH before kernel stack establishment')
                require(not (ins.raw[:1] in (b'\x66',b'\x67')),'unsupported PUSH width');debt+=self.word
            elif op in ('pusha','pushad'):
                require(self.bits==32 and ins.raw==b'\x60','unsupported PUSHA');debt+=32
            elif op=='pushf':
                require(ins.raw==b'\x9c' and bank!='uninitialized','unsupported PUSHF');debt+=self.word
            elif op=='pop':
                require(dest not in ('rsp','esp','sp') and ins.raw[:1] not in (b'\x66',b'\x67'),'unsupported POP target/width')
                debt-=self.word
            elif op in ('popa','popad'):
                require(self.bits==32 and ins.raw==b'\x61','unsupported POPA');debt-=32
            elif op=='ret':
                require(ins.raw==b'\xc3' and returns,'unbound assembly RET')
                target,old_bank,old_debt,_=returns[-1]
                require(bank==old_bank and debt-self.word==old_debt,'unbalanced assembly RET')
                self.returns+=1;todo.append((target,bank,old_debt,returns[:-1]));continue
            elif op=='iretq':
                require(self.bits==64 and ins.raw==b'\x48\xcf' and address==self.symbols['task_pair_iret'],
                    'unexpected architectural return')
                require(bank=='irq' and debt==40 and not returns,'unbalanced protected-frame IRET')
                self.irets+=1;continue
            elif op=='hlt':
                require(ins.raw==b'\xf4','unsupported HLT');self.halts+=1;continue
            elif op in ASM_ORDINARY:
                if dest in SP_NAMES and op not in ASM_READONLY and not reset:
                    require(dest==('rsp' if self.bits==64 else 'esp'),'partial stack-pointer write')
                    if op in ('sub','add'):
                        value=immediate(args);require(value>=0,'negative stack immediate');debt+=value if op=='sub' else -value
                    elif op=='and':
                        require(self.bits==64 and ins.raw==bytes.fromhex('4883e4f0') and args=='rsp,0xfffffffffffffff0',
                            'unsupported stack alignment')
                        debt+=(self.banks[bank][1]-debt)%16
                    else:raise ProofError(f'unmodeled assembly SP write at {address:#x}')
                for register,sign,number in re.findall(r'\[(rsp|esp)(?:([+-])(0x[0-9a-f]+))?\]',args):
                    offset=0 if not number else int(number,16)*(1 if sign=='+' else -1)
                    require(bank!='uninitialized' and offset>=0 and offset+self.word<=debt,
                        f'assembly memory access outside live stack at {address:#x}')
            else:raise ProofError(f'unsupported assembly instruction at {address:#x}: {op} {args}')
            if bank!='uninitialized':self.record(bank,debt,address,'instruction')
            todo.append((ins.following,bank,debt,returns))
        return dict(root=root,bits=self.bits,maximum=dict(self.maximum),witness=dict(self.witness),
            states=len(states),reachable_instructions=len(self.visited),instruction_addresses=sorted(self.visited),
            native_calls=list(self.calls),assembly_calls=list(self.assembly_calls),
            physical_stack_resets=list(self.resets),balanced_assembly_returns=self.returns,
            balanced_kernel_iret_sites=self.irets,nonreturning_halt_paths=self.halts)

def prove(image,core_rows,ordinary_rows):
    import task_pair_rusage_normal_guest_binding as binding
    inputs=source_binding();bound=binding.prove(image,core_rows,ordinary_rows)
    executable=image['executable_binding'];path=Path(executable['linked']['path']);before=stack.identity(path)
    parsed=elf(path.read_bytes());s={n:r['value'] for n,r in parsed['symbols'].items()}
    rows=executable['images'][0]['core']+executable['images'][0]['ordinary']['objects']
    spans=[(row['base'],row['base']+row['bytes']) for row in rows]
    require(len(spans)==22,'incomplete original native inventory')
    lo,hi=min(a for a,b in spans),max(b for a,b in spans)
    objdump=Path(shutil.which('objdump')).resolve();decoder=stack.identity(objdump)
    instructions=stack.decode(section_bytes_at(parsed,lo,hi-lo),lo,objdump)
    disassembly=image['native_disassembly'];require(stack.identity(disassembly['path'])==disassembly,'native disassembly changed')
    cursor=lo
    for line in Path(disassembly['path']).read_text().splitlines():
        match=re.match(r'^\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}[ \t]+)+)(.*)$',line)
        if not match:continue
        address=int(match[1],16);raw=bytes.fromhex(match[2])
        require(address==cursor and address in instructions and raw==instructions[address].raw,'native disassembly coverage differs')
        cursor+=len(raw)
    require(cursor==hi,'native disassembly omits complete object bytes')
    native=NativeAnalyzer(instructions,spans,s,-1,262144)
    roots={row['name']:s[row['name']] for row in executable['images'][0]['core']}
    for row in executable['images'][0]['ordinary']['objects']:roots.update(row['exports'])
    measured={name:native.function(address) for name,address in roots.items()}
    not_sites=[dict(address=i.address,bytes=i.raw.hex(),operands=i.operands) for i in instructions.values() if i.operation=='not']
    require(len(not_sites)==6 and all(row['bytes']=='48f7d0' and row['operands']=='rax' for row in not_sites),
        'Core-v8 NOT inventory changed')
    banks={name:(s['task_pair_'+name+'_bottom'],s['task_pair_'+name+'_top']) for name in ('boot','fault','syscall','irq')}
    policy=json.loads(POLICY.read_bytes())
    for name,(bottom,top) in banks.items():
        require(top-bottom==policy['budgets'][name] and bottom%16==top%16==0,'actual physical stack extent changed')
    raw32=section_bytes_at(parsed,s['_start'],s['long_entry']-s['_start'])
    raw64=section_bytes_at(parsed,s['long_entry'],lo-s['long_entry'])
    asm32=decode32(raw32,s['_start'],objdump);asm64=stack.decode(raw64,s['long_entry'],objdump)
    paths={}
    paths['bootstrap32']=AssemblyAnalyzer(asm32,32,s,banks,native,set(roots.values())).run(
        s['_start'],'uninitialized',0,far_exit=s['long_entry'])
    for name,start,bank,debt in [('bootstrap64','long_entry','boot',0),
        ('syscall','task_pair_syscall_entry64','uninitialized',0),
        ('IRQ0','task_pair_irq_entry64','irq',40),
        ('fault-error','task_pair_unexpected64','fault',48),
        ('fault-no-error','task_pair_unexpected64','fault',40)]:
        paths[name]=AssemblyAnalyzer(asm64,64,s,banks,native,set(roots.values())).run(s[start],bank,debt)
    reached=set().union(*(set(row['instruction_addresses']) for row in paths.values()))
    require(not any(s['pit_cpl3_user_a']<=address<s['pit_cpl3_user_end'] for address in reached),
        'kernel CFG enters user instruction bytes without IRET')
    require(not any(i.operation in ('ud2','int3','int1','int') for i in asm64.values()),
        'legacy deliberate exception instruction selected in assembly')
    excluded=('pt_nx_page_fault64','cow_pte_page_fault64','pde_2m_unmap_fault_load64',
        'pdpt_1g_unmap_fault_load64','us_page_fault64','pt_protect_page_fault64','pt_revoke_page_fault64')
    require(not any(name in s for name in excluded),'legacy fault-probe feature selected')
    require(s.get('rsp0_ring3_fault64',-1) not in reached,'legacy UD completion handler reachable')
    peaks={name:max(row['maximum'][name] for row in paths.values()) for name in banks}
    requirements={name:dict(maximum_stack_bytes=peaks[name],required_stack_bytes=3*peaks[name]+4096,
        reservation_bytes=policy['budgets'][name],margin_bytes=policy['budgets'][name]-3*peaks[name]-4096) for name in banks}
    require(all(row['margin_bytes']>=0 for row in requirements.values()),'unchanged four-stack margin exhausted')
    syscall=[row for row in paths['syscall']['native_calls'] if row['target']==s['native_task_pair_rusage_syscall']]
    irq=[row for row in paths['IRQ0']['native_calls'] if row['target']==s['native_task_pair_rusage_pit_capture']]
    require(len(syscall)==len(irq)==1,'actual caller sites missing or duplicated')
    require(syscall[0]['caller_debt']==irq[0]['caller_debt']==160,'actual raw-frame call debt changed')
    require(syscall[0]['peak']==168+measured['native_task_pair_rusage_syscall']['bytes'],'syscall peak composition mismatch')
    require(irq[0]['peak']==168+measured['native_task_pair_rusage_pit_capture']['bytes'],'IRQ peak composition mismatch')
    require(stack.identity(path)==before and stack.identity(objdump)==decoder,'image or decoder changed')
    return dict(schema=SCHEMA,status='STATIC_PROVED',inputs=inputs,image=before,decoder=decoder,binding=bound,
        native_objects=22,ordinary_graph=dict(objects=6,records=28,relocations=13,capacity=24),
        all_native_export_bounds=measured,original_native_checker_copy=True,exact_added_not_rax_sites=not_sites,
        unsigned_division_trap_sites=sorted(native.arithmetic_trap_sites),
        native_disassembly=disassembly,native_instruction_inventory=dict(collections.Counter(i.operation for i in instructions.values())),
        native_decoded_instructions=len(instructions),assembly32_decoded_instructions=len(asm32),assembly64_decoded_instructions=len(asm64),
        roots=paths,stacks=requirements,minimum_capacity_multiple=3,additional_reserve_bytes=4096,
        positive_boot_features=sorted(image['prepared']['defines']),excluded_legacy_fault_entry_symbols=list(excluded),
        assembly_deliberate_exception_opcodes=0,legacy_UD_completion_reachable=False,
        syscall_peak=syscall[0]['peak'],IRQ_peak=irq[0]['peak'],standalone_stack_bound_reused=False,
        complete_final_image_call_graph_remeasured=True,actual_subject_entries=0,guest_executions=0,
        hardware_entry_runtime_observed=False,full_linux_acceptance='HOLD')

