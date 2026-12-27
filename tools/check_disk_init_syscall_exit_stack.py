#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bound the current CPL3 SYSCALL callback's exit path on its existing stack.

This is an additional exact-image proof. The complete runtime verifier still
owns native admission, compiler custody and guest qualification. No original
boot/fault analyzer, compiler lock, capacity or stack reservation is changed.
"""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import re
import shutil
import struct
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Syscall-exit stack qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tools'), str(ROOT / 'tests')]
import check_disk_init_boot_stack as stack
import disk_init_native_callback as native_callback
import framecall_contract as frame_contract
import check_disk_init_fault_stack as image_binding
import author_disk_init_syscall_start as syscall_start_author
import disk_init_callback_dispatch_build_support as dispatch_component

sha, identity, elf, require = stack.sha, stack.identity, stack.elf, stack.require
POLICY = ROOT / 'compatibility/disk-init-syscall-exit-stack-abi.json'
CAPTURE_LOCK = ROOT / 'compatibility/hia-syscall-capture-toolchain-lock.json'
CAPTURE_OVERLAY = ROOT / 'tools/hia_syscall_capture_overlay.py'
CAPTURE_EXPORT = 'native_syscall_capture'
SYSCALL_START_EXPORT = 'native_disk_init_syscall_start'
SYSCALL_START_SOURCE = ROOT / 'src/disk_init_syscall_start.hepta'
SYSCALL_START_ABI = ROOT / 'compatibility/disk-init-syscall-start-abi.json'
BRIDGE_EXPORT = 'native_disk_init_usercopy_frame'
PUBLISHER_EXPORT = 'native_disk_init_exit_publish'
OBSERVER_EXPORT = 'native_disk_init_callback_observe'
OBSERVER_SOURCE = ROOT / 'src/disk_init_callback_observe.hepta'
OBSERVER_ABI = ROOT / 'compatibility/disk-init-callback-observe-abi.json'
PUBLISHER_SOURCE = ROOT / 'src/disk_init_exit_publish.hepta'
PUBLISHER_ABI = ROOT / 'compatibility/disk-init-exit-publish-abi.json'
KINDS = ('original-assembly-publication-v1', 'hia-exit-publish-v1')
CALLBACK_KINDS = ('original-assembly-observation-v1', 'hia-callback-observe-v1')
DISPATCH_KINDS = ('original-assembly-bridge-selection-v1', 'hia-callback-dispatch-v1')
CALLBACK_MODES = ('legacy', 'native-dispatch')
DISPATCH_EXPORT = dispatch_component.EXPORT
DISPATCH_PROVIDER = dispatch_component.PROVIDER
FAULT_CAPTURE_KIND = 'hia-fault-publish-v1'
GPRS = ('rax','rbx','rcx','rdx','rsi','rdi','rbp','r8','r9','r10','r11','r12','r13','r14','r15')
SAVED = ('rbx','rbp','r12','r13','r14','r15')
HIGH_ALIAS = 0xffff800000000000
SOURCE_HASHES = {
    'src/x86_native_syscall_dispatch.hepta':'1d86f69c360e01992e40c207aa85255c8190736fb65f030b6109fd5b2b962ac6',
    'src/disk_init_syscall_gs.hepta':'15de0aadb1620f36a45c3e4802af4ad2fb5d129ee936ccef39629302659d2d8f',
    'src/disk_init_syscall_setup.hepta':'a8f9e20ee37983bbad734ea7dc8ef68f37716ab48c29b4de1dcd84348d7595a9',
}


def dispatch_kind(callback_kind):
    require(callback_kind in CALLBACK_MODES, 'unsupported explicit callback dispatch mode')
    return DISPATCH_KINDS[CALLBACK_MODES.index(callback_kind)]


def source_paths(*,callback_kind='legacy',launch=False,callback_exit=False,frame=False,frame_observe=False,prepared=False,entrycall=False,ingress=False,framevector=False):
    expected_dispatch_kind=dispatch_kind(callback_kind)
    paths=set(image_binding.source_paths()) | {
        Path(__file__).resolve(), POLICY, CAPTURE_LOCK, CAPTURE_OVERLAY,
        SYSCALL_START_SOURCE, SYSCALL_START_ABI, Path(syscall_start_author.__file__).resolve(),
        ROOT / 'arch/x86_64/disk_init_syscall_start_boot.S',
        ROOT / 'arch/x86_64/disk_init_timer_activate_boot.S',
        ROOT / 'arch/x86_64/disk_init_loader_alias_start_boot.S',
        ROOT / 'tools/author_disk_init_loader_alias_start_boot.py',
        ROOT / 'tools/author_disk_init_timer_activate_boot.py',
        ROOT / 'tools/author_disk_init_syscall_start_boot.py',
        PUBLISHER_SOURCE, PUBLISHER_ABI, ROOT / 'tests/disk_init_exit_publish_build_support.py',
        OBSERVER_SOURCE, OBSERVER_ABI, ROOT / 'tests/disk_init_callback_observe_build_support.py',
        ROOT / 'tools/bootstrap_hia_syscall_capture.py',
        ROOT / 'tests/test_disk_init_syscall_exit_stack.py',
        ROOT / 'docs/native-disk-init-syscall-exit-stack.md',
        *(ROOT / path for path in SOURCE_HASHES)}
    if expected_dispatch_kind==DISPATCH_KINDS[1]:
        paths.update(dispatch_component.source_paths())
        paths.add(ROOT / 'tests/test_disk_init_callback_dispatch_stack.py')
    if launch:
        import disk_init_launch
        paths.update(disk_init_launch.source_paths())
        if prepared:
            import disk_init_prepare_user as ready
            paths.update(ready.source_paths())
            if entrycall:
                import disk_init_user_entry as entry
                paths.update(entry.source_paths())
    if callback_exit:
        import disk_init_callback_exit as completion
        paths.update({Path(completion.__file__).resolve(), completion.SOURCE})
    if frame:
        import disk_init_callback_frame as delivery
        paths.update({Path(delivery.__file__).resolve(), Path(delivery.contract.__file__).resolve(),
                      delivery.SOURCE, delivery.LOCK})
        if frame_observe:
            paths.add(delivery.OBSERVE)
            if ingress or framevector:
                paths.add(delivery.INGRESS)
            if framevector:
                import disk_init_entry_vectors as vectors
                import disk_init_fault_stop as nested
                import disk_init_direct_frame as leaf
                paths.add(Path(leaf.__file__).resolve())
                paths.update(vectors.source_paths() | nested.source_paths())
                paths.update((delivery.VECTOR_LOCK,delivery.PAIR_LOCK,delivery.PAIR_SOURCE,
                              delivery.HALT_LOCK,delivery.HALT_SOURCE,delivery.TAIL_LOCK,delivery.TAIL_SOURCE,
                              delivery.CAPTURE_LOCK,delivery.CAPTURE_SOURCE,
                              ROOT/"tools/disk_init_frame_transfer.py"))
    return paths


def load_policy():
    policy = json.loads(POLICY.read_bytes())
    require(policy['required_fault_capture_kind']==FAULT_CAPTURE_KIND, 'required native fault capture kind changed')
    require(policy['schema']=='heptakernel.disk-init-syscall-exit-stack-abi.v2', 'unknown syscall-exit stack policy')
    require(policy['scope']=="single-BSP legacy CPL3 64-bit SYSCALL through the current callback's terminal-exit or fail-stop branch",
            'syscall-exit scope changed')
    require((policy['syscall_stack_bytes'],policy['stack_alignment'],
             policy['minimum_capacity_multiple'],policy['additional_reserve_bytes'])==(262144,16,3,4096),
            'syscall-stack extent or margin changed')
    require(policy['hardware_entry_stack_bytes']==0, 'SYSCALL hardware stack model changed')
    require(policy['capture_synthesized_push_order']==['SS','RSP','RFLAGS','CS','RIP'] and
            policy['capture_gpr_push_order']==list(GPRS) and policy['callback_gpr_push_order']==list(SAVED),
            'captured or callback register order changed')
    require(policy['callback_alignment_bytes']==8 and policy['expected_derived_callback_debt']==224,
            'callback stack checkpoint changed')
    require(policy['descriptor_fields']==dict(callback=0,stack_exchange=8) and
            (policy['descriptor_bytes'],policy['process_bytes'],policy['runtime_bytes'])==(32,32,512),
            'entry or publication root contract changed')
    require(policy['bridge_root_bytes']==[160,4096,122880] and
            policy['terminal_bridge_status']==policy['terminal_phase']==16, 'bridge/exit contract changed')
    require(policy['accepted_exit_kinds']==list(KINDS) and policy['default_expected_exit_kind']==KINDS[1],
            'legacy baseline must not silently qualify the new HIA exit path')
    require(policy['accepted_callback_kinds']==list(CALLBACK_KINDS) and
            policy['default_expected_callback_kind']==CALLBACK_KINDS[1],
            'legacy callback observation must not qualify the HIA observer')
    require(policy['observer_root_bytes']==[512,8] and policy['observer_machine_argument_words']==6,
            'callback observer root or scalar transport changed')
    require(policy['source_sha256']==SOURCE_HASHES, 'privileged entry source pin changed')
    for path,digest in SOURCE_HASHES.items():
        require(sha((ROOT/path).read_bytes())==digest, 'privileged entry source changed: '+path)
    require(policy['msr_setup']==dict(kernel_code_selector=8,kernel_data_selector=16,
        saved_user_code_selector=67,saved_user_data_selector=59,fmask=292608,lstar_alias=str(HIGH_ALIAS)),
        'SYSCALL MSR initialization contract changed')
    for name in ('entry_stack_switch_bound','all_native_text_and_objects_bound',
                 'all_reachable_native_calls_analyzed','old_boot_and_fault_policies_unchanged'):
        require(policy[name] is True, 'missing syscall-exit proof obligation: '+name)
    for name in ('ordinary_user_return_qualified','irq_or_nested_entry_qualified',
                 'fred_or_shadow_stack_qualified','privileged_host_execution','runtime_qualified'):
        require(policy[name] is False, 'unsupported syscall-exit proof credit: '+name)
    require(policy['guest_executions']==0 and policy['full_linux_acceptance']=='HOLD', 'unexpected execution credit')
    require(len(policy['preconditions'])==7 and len(policy['limitations'])==6, 'entry assumptions changed')
    require(policy['reference']==dict(publisher='Intel',
        manual="Intel 64 and IA-32 Architectures Software Developer's Manual, revision 090, Volume 2B",
        instructions=['SWAPGS','SYSCALL'],
        url='https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf',
        pages=[1981,1983]), 'architecture reference changed')
    publisher=json.loads(PUBLISHER_ABI.read_bytes())
    require(publisher['schema']=='heptakernel.disk-init-exit-publish-abi.v1' and
            publisher['source_sha256']==sha(PUBLISHER_SOURCE.read_bytes())==
            policy['publisher_source_sha256'], 'reviewed exit publisher source changed')
    require(publisher['export']==PUBLISHER_EXPORT and publisher['parameters']==['readbuf','mutbuf'] and
            publisher['exact_root_bytes']==[32,512], 'exit publisher ABI changed')
    observer=json.loads(OBSERVER_ABI.read_bytes())
    require(observer['schema']=='heptakernel.disk-init-callback-observe-abi.v1' and
            observer['source_sha256']==sha(OBSERVER_SOURCE.read_bytes())==
            policy['observer_source_sha256'], 'reviewed callback observer source changed')
    require(observer['export']==OBSERVER_EXPORT and
            observer['parameters']==['mutbuf','mutbuf','u64','u64'] and
            observer['exact_root_bytes']==[512,8] and observer['machine_argument_words']==6,
            'callback observer ABI changed')
    old=stack.load_policy()
    require(old['separate_stack_bytes']['syscall']==262144, 'original syscall reservation changed')
    require(old['minimum_capacity_multiple']==3 and old['additional_reserve_bytes']==4096, 'original stack policy changed')
    return policy


def compact(operand):
    return operand.replace(' ','').replace('+0x0]',']')


class EntryCursor:
    """Consume actual contiguous native instructions and derive stack effects."""
    def __init__(self,instructions,start,top_modulo):
        self.instructions,self.at,self.top_modulo=instructions,start,top_modulo
        self.debt,self.maximum=0,0
        self.steps,self.guards=[],[]

    def take(self,operation,operands=None,*,raw=None,change=0,label=None):
        instruction=self.instructions.get(self.at)
        require(instruction is not None and instruction.operation==operation,
                'unexpected native capture operation at '+hex(self.at))
        if operands is not None:
            accepted=(operands,) if isinstance(operands,str) else tuple(operands)
            require(compact(instruction.operands) in tuple(map(compact,accepted)),
                    'unexpected native capture operands at '+hex(self.at)+': '+instruction.operands)
        if raw is not None:
            require(instruction.raw==raw, 'native capture encoding changed at '+hex(self.at))
        # Every stack-changing instruction is an explicitly consumed architectural
        # push/pop/alignment below; the entire path has no gaps or unparsed code.
        self.debt+=change
        require(self.debt>=0, 'capture stack unwound above its admitted top')
        self.maximum=max(self.maximum,self.debt)
        self.steps.append(dict(address=instruction.address,bytes_hex=instruction.raw.hex(),
            operation=instruction.operation,operands=instruction.operands,stack_change=change,
            stack_debt=self.debt,label=label))
        self.at=instruction.following
        return instruction

    def guard(self,operation):
        branch=self.take(operation)
        require(branch.raw in (b'\x74\x02',b'\x75\x02'), 'capture guard is not a bounded UD2 skip')
        trap=self.instructions.get(self.at)
        require(trap is not None and trap.raw==b'\x0f\x0b' and trap.operation=='ud2',
                'capture guard lost its refusal trap')
        require(stack.direct_target(branch)==trap.following, 'capture guard branch target changed')
        self.guards.append(dict(address=branch.address,refusal=trap.address,success=trap.following))
        self.at=trap.following


def frame_guards(cursor):
    c=cursor
    c.take('test','rax,rax');c.guard('jne')
    c.take('test','rax,0xf');c.guard('je')
    c.take('mov','rdx,rax');c.take('shr','rdx,0x2f');c.take('test','rdx,rdx');c.guard('je')
    c.take('lea','rdx,[rax+0x9f]');c.take('shr','rdx,0x2f');c.take('test','rdx,rdx');c.guard('je')
    c.take('pushf',raw=b'\x9c',change=8,label='guard_flags_scratch')
    c.take('pop','rdx',raw=b'\x5a',change=-8)
    c.take('test','rdx,0x200');c.guard('je')
    c.take('mov','dx,cs');c.take('cmp','dx,0x8');c.guard('je')
    c.take('mov','dx,ss');c.take('cmp','dx,0x10');c.guard('je')
    c.take('mov','rdx,QWORD PTR [rax+0x80]');c.take('cmp','rdx,0x43');c.guard('je')
    c.take('mov','rdx,QWORD PTR [rax+0x98]');c.take('cmp','rdx,0x3b');c.guard('je')
    for offset in ('0x78','0x90'):
        c.take('mov','rdx,QWORD PTR [rax+'+offset+']')
        c.take('test','rdx,rdx');c.guard('jne')
        c.take('shr','rdx,0x2f');c.take('test','rdx,rdx');c.guard('je')
    c.take('mov','rdx,QWORD PTR [rax+0x88]')
    c.take('test',('rdx,0xffffffffffdaf028','rdx,0xffdaf028'));c.guard('je')
    c.take('and','rdx,0x202');c.take('cmp','rdx,0x202');c.guard('je')


def capture_entry(instructions,symbols):
    """Exact legacy stack exchange, actual pushes, guard debt and callback call."""
    c=EntryCursor(instructions,symbols[CAPTURE_EXPORT],symbols['syscall_top']%16)
    c.take('swapgs',raw=bytes.fromhex('0f 01 f8'),label='trusted_kernel_gs')
    c.take('xchg',raw=bytes.fromhex('65 48 87 24 25 08 00 00 00'),label='kernel_stack_exchange')
    synthetic=(('ss',bytes.fromhex('6a 3b')),('user_rsp',bytes.fromhex('65 ff 34 25 08 00 00 00')),
        ('rflags',bytes.fromhex('41 53')),('cs',bytes.fromhex('6a 43')),('rip',bytes.fromhex('51')))
    for name,raw in synthetic:
        c.take('push',raw=raw,change=8,label='synthesized_'+name)
    for register in GPRS:
        index=stack.REG64.index(register)
        raw=(b'\x41' if index>=8 else b'')+bytes([0x50+index%8])
        c.take('push',register,raw=raw,change=8,label='captured_'+register)
    captured=c.debt
    c.take('cld',raw=b'\xfc')
    c.take('mov','rax,rsp',raw=bytes.fromhex('48 89 e0'),label='captured_frame_pointer')
    frame_guards(c)
    c.take('mov','rdi,rax',raw=bytes.fromhex('48 89 c7'),label='callback_frame_argument')
    c.take('mov','ecx,0xc0000101',raw=bytes.fromhex('b9 01 01 00 c0'))
    c.take('rdmsr',raw=bytes.fromhex('0f 32'),label='active_gs_descriptor')
    c.take('shl','rdx,0x20');c.take('or','rax,rdx')
    c.take('test','rax,rax');c.guard('jne')
    c.take('test','rax,0x7');c.guard('je')
    c.take('mov','rdx,rax');c.take('shr','rdx,0x2f');c.take('test','rdx,rdx');c.guard('je')
    c.take('lea','rdx,[rax+0xf]');c.take('shr','rdx,0x2f');c.take('test','rdx,rdx');c.guard('je')
    c.take('lea','rdx,[rdi+0xa0]',label='restore_admitted_stack_top')
    c.take('mov','QWORD PTR [rax+0x8],rdx',label='restore_descriptor_stack_slot')
    c.take('mov','rax,QWORD PTR [rax]',label='load_only_callback_target')
    c.take('test','rax,rax');c.guard('jne')
    c.take('mov','rdx,rax');c.take('shr','rdx,0x2f');c.take('test','rdx,rdx');c.guard('je')
    alignment=(c.top_modulo-c.debt)%16
    c.take('and','rsp,0xfffffffffffffff0',raw=bytes.fromhex('48 83 e4 f0'),
           change=alignment,label='callback_call_alignment')
    call=c.take('call','rax',raw=bytes.fromhex('ff d0'),change=8,label='resolved_callback_call')
    require(captured==8*(len(synthetic)+len(GPRS))==160 and alignment==0, 'capture extent/alignment changed')
    require(len(c.guards)==21 and c.debt==captured+8, 'pre-callback capture stack or guards changed')
    require(sum(row['label']=='guard_flags_scratch' for row in c.steps)==1, 'guard scratch push changed')
    return dict(entry=symbols[CAPTURE_EXPORT],callback_call=call.address,
        callback_return=call.following,hardware_stack_bytes=0,captured_frame_bytes=captured,
        synthesized_frame_bytes=8*len(synthetic),gpr_bytes=8*len(GPRS),
        temporary_guard_bytes=c.maximum-captured,alignment_bytes=alignment,
        callback_call_return_bytes=8,callback_entry_debt=c.debt,
        maximum_before_callback=c.maximum,guards=c.guards,steps=c.steps,
        target=symbols[native_callback.name(symbols)],target_from_bound_gs_descriptor=True,
        no_general_indirect_call_admission=True)


def bind_original_objects(images,rows,symbols):
    """Reread every raw object and resolve only its original direct rel32 calls."""
    bound=[]
    require(len({row['path'] for row in rows})==len(rows), 'duplicate native object path')
    for row in rows:
        path=Path(row['path']);raw=path.read_bytes()
        require(sha(raw)==row['object_sha256'], 'native raw object changed')
        header=elf(raw);original=header
        require(header['bits']==64 and header['kind']==1 and header['machine']==62,
                'syscall proof requires original ELF64 relocatable objects')
        text=original['sections']['.text'];wanted=bytearray(text['data'])
        require(row['text_bytes']==len(wanted)>0 and
                row['original_text_sha256']==sha(wanted), 'native original text receipt changed')
        exports={name:value for name,value in original['symbols'].items()
                 if value['info']==18 and value['section']==text['index']}
        require(set(exports)==set(row['exports']), 'native raw export set changed')
        require(all(symbols[name]-value['value']==row['text_base'] for name,value in exports.items()),
                'native raw-to-final anchor changed')
        relocation=original['sections'].get('.rela.text',dict(size=0,data=b''))
        require(relocation['size']%24==0 and
                all(not value['size'] or name=='.rela.text'
                    for name,value in original['sections'].items() if value['type'] in (4,9)),
                'unexpected native relocation section')
        relocations=[]
        for at in range(0,relocation['size'],24):
            offset,info,addend=struct.unpack_from('<QQq',relocation['data'],at)
            require(info&0xffffffff==4 and addend==-4 and 1<=offset and offset+4<=len(wanted),
                    'unsupported native relocation')
            tail=False
            if 'boot_transfer_site' in symbols:
                import bootflow_contract as transport
                expected=transport.ROOT_OBJECT if transport.rooted(symbols) else transport.TAIL_OBJECT
                import disk_init_boot_view as view
                site=0x15a1+transport.prefix(symbols)
                if transport.rooted(symbols) and view.selected(original):
                    expected,site=view.OBJECT,view.CONTINUATION+1
                tail=(row['object_sha256']==expected and offset==site and
                      info==((6<<32)|4) and set(exports)=={transport.SYMBOL})
            if frame_contract.transferred(symbols):
                import framecall_contract as frame
                expected,site=((frame.CAPTURE_OBJECT,0xe2e) if frame.resident(symbols)
                               else (frame.TAIL_OBJECT,0xe2c))
                tail=tail or (row['object_sha256']==expected and offset==site and
                              info==((6<<32)|4) and set(exports)=={frame.SYMBOL})
            require(wanted[offset-1]==(0xe9 if tail else 0xe8) and wanted[offset:offset+4]==bytes(4),
                    'unexpected native branch relocation')
            indexed={section['index']:section for section in original['sections'].values()}
            symbol_table=indexed[relocation['link']]
            require(symbol_table['type']==2 and symbol_table['stride']==24, 'native relocation symbol table changed')
            symbols_raw=symbol_table['data'];index=info>>32
            require(index*24+24<=len(symbols_raw), 'native relocation symbol index is out of range')
            name_at=struct.unpack_from('<I',symbols_raw,index*24)[0]
            strings=indexed[symbol_table['link']]['data']
            require(name_at<len(strings) and b'\x00' in strings[name_at:], 'native relocation symbol name is invalid')
            name=strings[name_at:].split(b'\x00',1)[0].decode()
            require(name in symbols, 'native relocation target absent from image')
            if tail:
                require(name=='native_disk_init_stop_start', 'terminal transfer targets wrong owner')
            displacement=symbols[name]+addend-row['text_base']-offset
            require(-(1<<31)<=displacement<(1<<31), 'native CALL displacement overflow')
            struct.pack_into('<i',wanted,offset,displacement)
            relocations.append(dict(offset=offset,target=name,address=symbols[name]))
            if tail:
                relocations[-1]['kind']='tail'
        require(len(relocations)==len(row['relocations']), 'native relocation count differs')
        for image in images:
            require(image_binding.section_bytes(image,row['text_base'],len(wanted))==wanted,
                    'whole native text differs from reread original object')
        bound.append(dict(object=identity(path),text_base=row['text_base'],text_bytes=len(wanted),
            original_text_sha256=sha(text['data']),loaded_text_sha256=sha(wanted),
            exports=row['exports'],relocations=relocations))
    return bound


def bind_capture_lock(rows,policy):
    lock=json.loads(CAPTURE_LOCK.read_bytes())
    require(lock['schema']=='heptakernel.hia-syscall-capture-toolchain-lock.v1',
            'capture lock schema changed')
    require(lock['terminal_text_sha256']==policy['capture_terminal_text_sha256'] and
            lock['compiler_sha256']==policy['capture_compiler_sha256'], 'capture native release changed')
    require(lock['overlay_sha256']==sha(CAPTURE_OVERLAY.read_bytes()) and
            lock['base_lock_sha256']==sha((ROOT/lock['base_lock']).read_bytes()),
            'capture overlay or original kernel lock changed')
    require(lock['first_instruction']=='swapgs' and lock['first_memory_operation']=='xchg rsp,gs:8',
            'capture lock entry boundary changed')
    matches=[row for row in rows if CAPTURE_EXPORT in row['exports']]
    require(len(matches)==1, 'native syscall capture object is not unique')
    row=matches[0]
    require(not row['relocations'] and
            row['original_text_sha256']==row['loaded_text_sha256']==lock['terminal_text_sha256'],
            'native syscall capture is not the unchanged complete released text')
    return dict(lock=identity(CAPTURE_LOCK),overlay=identity(CAPTURE_OVERLAY),
        original_text_sha256=row['original_text_sha256'],object_path=row['path'],
        object_sha256=row['object_sha256'],text_base=row['text_base'],text_bytes=row['text_bytes'],
        compiler_sha256=lock['compiler_sha256'],baseline_native_compiler_validation_required=True)


def bind_physical(images,physical,*,frame_observe=False):
    """Reuse strict loaded-image checks and add the exact syscall roots."""
    all_roots=image_binding.bind_physical(images,physical)
    s=physical['symbols'];roots={row['name']:row for row in physical['resident_roots']}
    require(s['syscall_top']-s['syscall_stack']==262144 and
            s['syscall_top']%16==s['syscall_stack']%16==0, 'syscall stack extent or alignment changed')
    require(s['runtime_state']==s['exec_fetch_context'] and
            s['exec_fetch_context_end']==s['runtime_state']+512, 'runtime root changed')
    require(s['process_state']==s['frame_bridge_context']+13680==
            s['system_context']+79280 and
            s['frame_bridge_context_end']==s['process_state']+32 and
            s['system_context_end']==s['system_context']+122880, 'process root moved')
    require(roots['system_context']==dict(name='system_context',start=s['system_context'],
            end=s['system_context']+122880,bytes=122880,kind='system-context'),
            'process root lacks its original resident owner')
    require(s['gs_descriptor']==s['user_context'] and
            s['initial_frame']==s['user_context']+32 and
            s['user_context_end']==s['user_context']+192, 'GS descriptor/frame layout changed')
    require(roots['user_context']==dict(name='user_context',start=s['user_context'],
            end=s['user_context']+192,bytes=192,kind='mutable'), 'GS root extent changed')
    require(roots['user_context_request']==dict(name='user_context_request',start=s['user_context_request'],
            end=s['user_context_request']+80,bytes=80,kind='readonly'), 'context request owner changed')
    views=[dict(name='process',address=s['process_state'],bytes=32,readonly=True),
           dict(name='runtime',address=s['runtime_state'],bytes=512,readonly=False),
           dict(name='gs_descriptor',address=s['gs_descriptor'],bytes=32,readonly=False),
           dict(name='captured_slot',address=s['captured_frame'],bytes=8,readonly=False)]
    require(s['captured_frame']==s['user_context_end'] and
            roots['captured_frame']==dict(name='captured_frame',start=s['captured_frame'],
                end=s['captured_frame']+8,bytes=8,kind='mutable'), 'captured-frame slot root changed')
    if frame_observe:
        import disk_init_callback_frame as delivery
        views[-1]['name']='reserved_legacy_slot'
        for name,label in zip(delivery.SLOTS,('frame_input','rsp_input','captured_slot'),strict=True):
            views.append(dict(name=label,address=s[name],bytes=8,readonly=False))
        for image in images:
            delivery.bind_observation(image,s)
    spans=sorted((row['address'],row['address']+row['bytes']) for row in views)
    require(all(left[1]<=right[0] for left,right in zip(spans,spans[1:])), 'syscall roots overlap')
    for stack_row in all_roots['stacks']:
        require(all(end<=stack_row['address'] or stack_row['top']<=start for start,end in spans),
                'entry/publication root aliases an active stack')
    request=struct.pack('<10Q',2,s['__kernel_start'],s['__kernel_end'],
        s[native_callback.name(s)],s['syscall_stack'],s['syscall_top'],s['user_context'],0,
        s['native_disk_init_timer_irq'],s['irq_state'])
    for image in images:
        require(image_binding.section_bytes(image,s['user_context_request'],80,section='.rodata')==request,
                'context constructor request or callback/stack target changed')
    return dict(syscall_stack=dict(address=s['syscall_stack'],top=s['syscall_top'],bytes=262144),
        views=views,all_resident_roots_checked=all_roots['provided_resident_roots_bound'],
        context_request_bytes=80,context_request_sha256=sha(request),
        original_context_constructor_required=True,all_four_stacks_excluded_from_views=True,
        descriptor_and_stack_mapping_requires_successful_original_admission=True)


def sequence(base):
    value=bytearray();parts={}
    def emit(name,raw,**fields):
        require(name not in parts, 'duplicate instruction sequence label')
        parts[name]=dict(address=base+len(value),bytes=len(raw),hex=raw.hex(),**fields)
        value.extend(raw)
    def rip(name,opcode,target,trailer=b''):
        following=base+len(value)+len(opcode)+4+len(trailer)
        displacement=target-following
        require(-(1<<31)<=displacement<(1<<31), 'instruction target exceeds rel32')
        emit(name,opcode+struct.pack('<i',displacement)+trailer,target=target)
    return value,parts,emit,rip


def bind_setup(images,s,*,launch_rows=None,prepared=False,entrycall=False):
    """Bind the HIA coordinator transport and its retained provider semantics."""
    removed={'gs_arguments_site','gs_call_site','gs_call_return','setup_call_site','setup_call_return'}
    require(not removed & set(s), 'obsolete direct GS/MSR transport labels remain')
    require(all(not removed & set(image['symbols']) for image in images),
            'actual ELF retains obsolete direct GS/MSR transport labels')
    raw=SYSCALL_START_SOURCE.read_bytes()
    require(raw==syscall_start_author.source(), 'syscall-start source derivation changed')
    contract=json.loads(SYSCALL_START_ABI.read_bytes())
    require(contract['schema']=='heptakernel.disk-init-syscall-start-abi.v1' and
            contract['source']=='src/disk_init_syscall_start.hepta' and
            contract['source_sha256']==sha(raw) and contract['export']==SYSCALL_START_EXPORT,
            'syscall-start source/ABI binding changed')
    require(contract['profile']=='hepta.hia.program.kernel-tlb.v1' and
            contract['parameters']==['descriptor:u64','callback:u64','stack:u64','gdt:u64','capture:u64'] and
            contract['result']=='u64' and contract['status_bits']==64 and
            contract['provider_order']==['gs','setup'] and
            contract['gs_nonzero_returns_before_setup'] is True and contract['external_imports']==0 and
            contract['high_alias']==HIGH_ALIAS and contract['setup_snapshot']==[0,0,0,0xd00],
            'syscall-start retained provider contract changed')
    retained=[]
    for relative,body,renamed,mapping in syscall_start_author.retained_source():
        retained.append(dict(source=relative,source_sha256=sha((ROOT/relative).read_bytes()),
            original_functions_sha256=sha(body.encode()),retained_functions_sha256=sha(renamed.encode()),
            renames=mapping))
    require(contract['retained']==retained, 'syscall-start original provider source bodies changed')
    if launch_rows is not None:
        import disk_init_launch
        transport=disk_init_launch.bind_setup(images,s,launch_rows,prepared=prepared,entrycall=entrycall)
    else:
        arguments,parts,emit,rip=sequence(s['syscall_start_arguments_site'])
        for name,opcode,target in (('descriptor','48 8d 3d','gs_descriptor'),
                ('callback','48 8d 35','syscall_callback'),('stack_top','48 8d 15','syscall_top'),
                ('gdt','48 8d 0d','gdt'),('native_capture','4c 8d 05',CAPTURE_EXPORT)):
            rip(name,bytes.fromhex(opcode),s[target])
        require(len(arguments)==35 and s['syscall_start_arguments_site']==s['user_context_guard_return'] and
                s['syscall_start_arguments_site']+len(arguments)==s['syscall_start_call_site'],
                'syscall-start five arguments are not adjacent')
        require(s['syscall_start_call_return']==s['syscall_start_call_site']+5,
                'syscall-start call-return boundary changed')
        call=b'\xe8'+struct.pack('<i',s[SYSCALL_START_EXPORT]-s['syscall_start_call_return'])
        guard=b'\x48\x85\xc0\x0f\x85'+struct.pack('<i',s['fatal_status']-(s['syscall_start_call_return']+9))
        require(s['syscall_start_call_return']+len(guard)==s['syscall_start_guard_return']==
                s['timer_activate_arguments_site']<s['enter_call_site']<s['boot_flow_end'],
                'syscall-start activation does not precede timer setup and user entry')
        for image in images:
            for address,wanted in ((s['syscall_start_arguments_site'],bytes(arguments)),
                    (s['syscall_start_call_site'],call),(s['syscall_start_call_return'],guard)):
                require(image_binding.section_bytes(image,address,len(wanted))==wanted,
                        'HIA GS/MSR coordinator instruction binding failed')
        transport=dict(coordinator_arguments=parts,coordinator_argument_hex=arguments.hex(),
            coordinator_call_hex=call.hex(),coordinator_guard_hex=guard.hex())
    return dict(transport,
        coordinator_export=SYSCALL_START_EXPORT,coordinator_source=identity(SYSCALL_START_SOURCE),
        coordinator_abi=identity(SYSCALL_START_ABI),coordinator_machine_argument_words=5,
        lstar=s[CAPTURE_EXPORT]+HIGH_ALIAS,kernel_gs_base=s['gs_descriptor'],
        callback=s[native_callback.name(s)],kernel_stack_top=s['syscall_top'],
        fmask=292608,if_and_df_cleared_by_original_setup=True,
        unchanged_providers=['native_vfs_syscall_gs','native_syscall_setup'],
        original_provider_bodies_retained_by_hia=True,msr_setup_owned_by_hia=True,
        gs_refusal_returns_before_setup=True,status_bits=64,assembly_direct_provider_calls=0,
        setup_snapshot=[0,0,0,0xd00],msr_values_require_actual_successful_guest_execution=True)


def bind_dispatch_selection(images,s,instructions,*,callback_exit=False,frame=False,frame_observe=False):
    """Bind the six-word adapter and full-width decisions after the original bridge."""
    require(len(images)==2 and [image['bits'] for image in images]==[64,32],
            'callback dispatch requires both ELF64 and ELF32 text bindings')
    names={'callback_dispatch_arguments_site','callback_dispatch_call_site',
        'callback_dispatch_call_return','callback_dispatch_action_site',
        'callback_dispatch_action_return','callback_dispatch_guard_return',
        'callback_finish_restore_frame_site',DISPATCH_EXPORT,DISPATCH_PROVIDER}
    target,extent=DISPATCH_EXPORT,512
    if callback_exit:
        import disk_init_callback_exit as completion
        target,extent=completion.SYMBOL,completion.EXTENT
        names.add(target)
    if frame:
        import disk_init_callback_frame as delivery
        target,extent=delivery.contract.SYMBOL,delivery.EXTENT
        names.add(target)
    require(names<=set(s), 'missing HIA callback dispatch symbols')
    for image in images:
        require(names<=set(image['symbols']) and all(
            image['symbols'][name]['value']==s[name] and
            image['symbols'][name]['section']==image['sections']['.text']['index']
            for name in names), 'callback dispatch symbol differs from actual loaded text')
    removed={'callback_finish_arguments_site','callback_finish_call_site',
        'callback_finish_call_return','callback_finish_guard_return'}
    require(not removed&set(s) and all(not removed&set(image['symbols']) for image in images),
            'callback dispatch retains an obsolete direct finish adapter')
    binding=dispatch_component.source_binding();contract=binding['contract']
    require((contract['bridge_classification_bits'],contract['terminal_bridge_low32'],
             contract['normal_bridge_low32'],contract['terminal_action'])==(32,16,0,16) and
            contract['terminal_action_requires_exact_u64_match_in_caller'] is True,
            'callback dispatch canonical terminal action contract changed')
    base=s['callback_dispatch_arguments_site']
    if frame:
        for image in images:
            delivery.bind(image,s,observe=frame_observe)
        code,parts,emit,rip=sequence(base)
        emit('frame_call',image_binding.section_bytes(images[0],base,s['callback_dispatch_call_return']-base),
            target=s[target])
    else:
        require(base==s['bridge_call_return'], 'dispatch does not immediately receive bridge RAX')
        code,parts,emit,rip=sequence(base)
        emit('complete_bridge_status',bytes.fromhex('49 89 c1'))
        rip('dispatch_frame_root',bytes.fromhex('48 8b 3d'),s['captured_frame'])
        emit('dispatch_frame_length',b'\xbe'+struct.pack('<I',160))
        rip('dispatch_runtime_root',bytes.fromhex('48 8d 15'),s['exec_fetch_context'])
        emit('dispatch_runtime_length',b'\xb9'+struct.pack('<I',extent))
        emit('dispatch_frame_scalar',bytes.fromhex('49 89 f8'))
        require(len(code)==30 and base+len(code)==s['callback_dispatch_call_site'] and
                s['callback_dispatch_call_return']==s['callback_dispatch_call_site']+5,
                'callback dispatch argument or call boundary changed')
        emit('dispatch_call',b'\xe8'+struct.pack('<i',
             s[target]-s['callback_dispatch_call_return']),target=s[target])
    require(base+len(code)==s['callback_dispatch_call_return'], 'dispatch return changed')
    if 'callback_ingress_arguments_site' in s:
        require(frame_observe and s['callback_ingress_release_site']==base+len(code),
                'ingress stack arguments not adjacent to return')
        emit('release_ingress',bytes.fromhex('48 83 c4 10'),stack_change=-16)
    require(base+len(code)==s['callback_dispatch_action_site'],
            'dispatch action selector is not adjacent to the return')
    pair='callback_framepair_site' in s
    require(not pair or (frame_observe and frame and 'callback_framevector_site' in s and
            s['callback_framepair_site']==s['callback_dispatch_action_site']), 'unbound callback result pair')
    action='rdx' if pair else 'rax'
    if 'callback_halt_site' in s:
        require(pair and frame and frame_observe, 'terminal callback lacks paired inputs')
        origin=delivery.contract.halt_origin(s)
        terminal=delivery.contract.halt_site(s)
        comparison=instructions.get(origin+0x900)
        resume=instructions.get(origin+0x91a)
        exit_branch=instructions.get(origin+0x920)
        require(comparison is not None and comparison.raw==bytes.fromhex('48 39 c8') and
                comparison.operation=='cmp' and compact(comparison.operands)=='rax,rcx' and
                resume is not None and resume.operation=='je' and stack.direct_target(resume)==origin+0x925 and
                exit_branch is not None and exit_branch.operation=='jmp' and
                resume.following==exit_branch.address and stack.direct_target(exit_branch)==terminal and
                base+len(code)==s['callback_dispatch_action_return']==s['callback_halt_site'],
                'native terminal decision or callback fallthrough changed')
    else:
        terminal=s['process_exit']
        comparison=instructions.get(s['callback_dispatch_action_site'])
        require(comparison is not None and comparison.raw==bytes.fromhex('48 83 fa 10' if pair else '48 83 f8 10') and
                comparison.operation=='cmp' and compact(comparison.operands)==action+',0x10',
                'dispatch terminal selection requires exact full-u64 equality to16')
        emit('terminal_comparison',comparison.raw)
        exit_branch=instructions.get(comparison.following)
        require(exit_branch is not None and exit_branch.operation=='je' and
                ((len(exit_branch.raw)==2 and exit_branch.raw[:1]==b'\x74') or
                 (len(exit_branch.raw)==6 and exit_branch.raw[:2]==b'\x0f\x84')) and
                stack.direct_target(exit_branch)==s['process_exit'],
                'dispatch terminal action lost the original exit-publication owner')
        emit('terminal_branch',exit_branch.raw,target=s['process_exit'])
        require(base+len(code)==s['callback_dispatch_action_return']==exit_branch.following,
                'dispatch terminal branch boundary changed')
    check=instructions.get(s['callback_dispatch_action_return'])
    require(check is not None and check.raw==bytes.fromhex('48 85 d2' if pair else '48 85 c0') and
            check.operation=='test' and compact(check.operands)==action+','+action,
            'dispatch refusal guard must preserve the full-u64 diagnostic')
    emit('refusal_comparison',check.raw)
    refusal=instructions.get(check.following)
    require(refusal is not None and refusal.operation=='jne' and
            ((len(refusal.raw)==2 and refusal.raw[:1]==b'\x75') or
             (len(refusal.raw)==6 and refusal.raw[:2]==b'\x0f\x85')) and
            stack.direct_target(refusal)==s['fatal_status'],
            'dispatch refusal target changed')
    emit('refusal_branch',refusal.raw,target=s['fatal_status'])
    require(base+len(code)==refusal.following==s['callback_dispatch_guard_return']==
            s['callback_finish_restore_frame_site'], 'dispatch normal-return boundary changed')
    for image in images:
        require(image_binding.section_bytes(image,base,len(code))==code,
                'callback dispatch argument, call or decision bytes changed')
    transport=dict(site=base,end=base+len(code),bytes=len(code),hex=code.hex(),parts=parts,
        call_target=s[target],call_return=s['callback_dispatch_call_return'],
        machine_argument_words=6,bridge_status_register=None if frame else 'r9',bridge_status_bits=32 if frame else 64,
        bridge_classification_bits=contract['bridge_classification_bits'],
        terminal_action=contract['terminal_action'],terminal_action_bits=64,refusal_status_bits=64,
        root_bytes=[160,4096,extent] if frame else [160,extent],scalar_copied_from_actual_frame_root=not frame,
        bridge_result_saved_before_root_materialization=not frame,
        original_exit_publication_target=terminal,source_binding=binding)
    if pair:
        transport.update(action_register='rdx',frame_or_diagnostic_register='rax')
    return transport,comparison,exit_branch,refusal


def bind_dispatch_objects(bound_objects,s):
    owners={}
    for name in (DISPATCH_EXPORT,DISPATCH_PROVIDER):
        selected=[row for row in bound_objects if name in row['exports']]
        require(len(selected)==1, 'required syscall provider is not uniquely bound: '+name)
        require(name in s and selected[0]['exports']=={name:s[name]},
                'callback dispatch/provider export binding changed: '+name)
        owners[name]=selected[0]
    caller,provider=owners[DISPATCH_EXPORT],owners[DISPATCH_PROVIDER]
    require(caller['object']['path']!=provider['object']['path'],
            'callback dispatch and original finish provider must be distinct objects')
    require(len(caller['relocations'])==1 and
            caller['relocations'][0]['target']==DISPATCH_PROVIDER and
            caller['relocations'][0]['address']==s[DISPATCH_PROVIDER] and not provider['relocations'],
            'dispatch does not share the unique import-free original finish provider')
    return owners


def analyze_dispatch(analyzer,s,owners):
    caller,provider=owners[DISPATCH_EXPORT],owners[DISPATCH_PROVIDER]
    dispatch=analyzer.function(s[DISPATCH_EXPORT])
    relocation=caller['relocations'][0]
    reached=set();pending=[s[DISPATCH_EXPORT]];provider_calls=[]
    while pending:
        address=pending.pop()
        if address in reached:continue
        require(caller['text_base']<=address<caller['text_base']+caller['text_bytes'],
                'dispatch call leaves the original bound object')
        require((address,'native') in analyzer.functions,
                'dispatch completion chain lacks an analyzed caller function')
        function=analyzer.functions[(address,'native')]
        require(function['return_sites']>0, 'dispatch caller lacks an ordinary return')
        reached.add(address)
        for call in function['calls']:
            if caller['text_base']<=call['target']<caller['text_base']+caller['text_bytes']:
                pending.append(call['target'])
            else:
                require(call['target']==s[DISPATCH_PROVIDER] and
                        call['address']==caller['text_base']+relocation['offset']-1,
                        'dispatch completion chain differs from its original provider call')
                provider_calls.append(call)
    require(len(provider_calls)==1,
            'dispatch completion chain differs from its original provider call')
    reached=set();pending=[s[DISPATCH_PROVIDER]]
    while pending:
        address=pending.pop()
        if address in reached:continue
        require(provider['text_base']<=address<provider['text_base']+provider['text_bytes'],
                'finish provider call leaves the original bound object')
        require((address,'native') in analyzer.functions,
                'dispatch completion chain lacks an analyzed finish provider')
        function=analyzer.functions[(address,'native')]
        require(function['return_sites']>0, 'original finish provider lacks an ordinary return')
        reached.add(address)
        pending.extend(call['target'] for call in function['calls'])
    require(not analyzer.handoff_sites, 'callback dispatch reaches an unmodeled stack handoff')
    return dict(dispatch,provider_call=provider_calls[0])


def bind_callback(images,s,capture,instructions,expected_callback_kind,callback_kind='legacy',*,callback_exit=False,frame=False,frame_observe=False):
    expected_dispatch_kind=dispatch_kind(callback_kind)
    if frame_contract.transferred(s):
        import disk_init_frame_transfer as transfer
        require(frame and frame_observe and callback_exit and expected_callback_kind==CALLBACK_KINDS[1]
                and expected_dispatch_kind==DISPATCH_KINDS[1], 'invalid frame transfer context')
        return transfer.callback(images,s,capture,expected_callback_kind,expected_dispatch_kind)
    base=s['syscall_callback'];code,parts,emit,rip=sequence(base)
    derived=0
    direct='callback_direct_site' in s
    saved=() if direct else SAVED
    if direct:
        import disk_init_direct_frame as leaf
        require(frame_observe and frame and 'callback_framepair_site' in s, 'unqualified direct callback')
        for image in images:
            leaf.bind(image,s)
    for register in saved:
        index=stack.REG64.index(register)
        raw=(b'\x41' if index>=8 else b'')+bytes([0x50+index%8])
        emit('push_'+register,raw,stack_change=8);derived+=8
    emit('align_callback',bytes.fromhex('48 83 ec 08'),stack_change=8);derived+=8
    if not direct:
        emit('clear_direction',b'\xfc')
    require(expected_callback_kind in CALLBACK_KINDS, 'unknown requested callback observation kind')
    new_names={'callback_observe_arguments_site','callback_observe_call_site',
        'callback_observe_call_return','callback_observe_guard_return',OBSERVER_EXPORT}
    if frame_observe:
        new_names-={'callback_observe_call_site','callback_observe_call_return'}
    present=new_names&set(s)
    require(not present or present==new_names, 'partial HIA callback observation symbols')
    kind=CALLBACK_KINDS[1] if present else CALLBACK_KINDS[0]
    require(kind==expected_callback_kind, 'actual callback differs from explicitly requested observation kind')
    observer_call=None
    if kind==CALLBACK_KINDS[0]:
        rip('save_frame_pointer',bytes.fromhex('48 89 3d'),s['captured_frame'])
        rip('observe_frame_pointer',bytes.fromhex('48 89 3d'),s['runtime_state']+192)
        rip('observe_callback_rsp',bytes.fromhex('48 89 25'),s['runtime_state']+184)
        rip('count_callback',bytes.fromhex('48 ff 05'),s['runtime_state']+32)
        rip('phase12',bytes.fromhex('48 c7 05'),s['runtime_state']+16,struct.pack('<I',12))
    elif frame_observe:
        require(base+len(code)==s['callback_observe_arguments_site'], 'callback input address changed')
        if 'callback_framevector_site' in s:
            emit('live_frame_address',bytes.fromhex('48 89 fa'))
            emit('live_callback_rsp',bytes.fromhex('48 89 e1'))
        elif 'callback_ingress_arguments_site' in s:
            emit('ingress_rsp',bytes.fromhex('54'),stack_change=8)
            emit('ingress_frame',bytes.fromhex('57'),stack_change=8)
        else:
            rip('save_callback_frame_input',bytes.fromhex('48 89 3d'),s['callback_frame_input'])
            rip('save_callback_stack_input',bytes.fromhex('48 89 25'),s['callback_stack_input'])
        require(base+len(code)==s['callback_observe_guard_return'], 'callback input extent changed')
    else:
        require(base+len(code)==s['callback_observe_arguments_site'],
                'HIA callback arguments do not follow the original saved-register prefix')
        emit('observer_frame_scalar',bytes.fromhex('49 89 f8'))
        emit('observer_rsp_scalar',bytes.fromhex('49 89 e1'))
        rip('observer_runtime_root',bytes.fromhex('48 8d 3d'),s['exec_fetch_context'])
        emit('observer_runtime_length',b'\xbe'+struct.pack('<I',512))
        rip('observer_captured_slot',bytes.fromhex('48 8d 15'),s['captured_frame'])
        emit('observer_slot_length',b'\xb9'+struct.pack('<I',8))
        require(base+len(code)==s['callback_observe_call_site'] and
                s['callback_observe_call_return']==s['callback_observe_call_site']+5 and
                s['callback_observe_call_site']-s['callback_observe_arguments_site']==30,
                'HIA callback observation call boundary changed')
        observer_call=dict(address=s['callback_observe_call_site'],
            return_site=s['callback_observe_call_return'],target=s[OBSERVER_EXPORT],target_name=OBSERVER_EXPORT)
        emit('observer_call',b'\xe8'+struct.pack('<i',s[OBSERVER_EXPORT]-s['callback_observe_call_return']))
        emit('observer_refusal_guard',b'\x48\x85\xc0\x0f\x85'+
            struct.pack('<i',s['fatal_status']-s['callback_observe_call_return']-9))
        require(base+len(code)==s['callback_observe_guard_return'],
                'HIA callback observation full-u64 guard boundary changed')
    require(base+len(code)==s['bridge_arguments_site'], 'callback prefix boundary changed')
    if not frame_observe:
        rip('bridge_frame',bytes.fromhex('48 8b 3d'),s['captured_frame'])
    bridge_target,context,extent=BRIDGE_EXPORT,'system_context',122880
    if frame:
        import disk_init_callback_frame as delivery
        bridge_target,context,extent=delivery.contract.SYMBOL,'exec_fetch_context',delivery.EXTENT
    if 'callback_framevector_site' in s:
        require(frame and frame_observe and 'callback_ingress_arguments_site' not in s, 'mixed frame conventions')
        rip('callback_vector',bytes.fromhex('48 8d 35'),s['callback_words'])
    else:
        emit('bridge_frame_length',b'\xbe'+struct.pack('<I',160))
        emit('bridge_user_window',b'\xba'+struct.pack('<I',0x600000))
        emit('bridge_user_length',b'\xb9'+struct.pack('<I',4096))
        rip('bridge_context',bytes.fromhex('4c 8d 05'),s[context])
        emit('bridge_context_length',bytes.fromhex('41 b9')+struct.pack('<I',extent))
    require(base+len(code)==s['bridge_call_site'] and
            s['bridge_call_return']==s['bridge_call_site']+5, 'native bridge call boundary changed')
    emit('bridge_call',b'\xe8'+struct.pack('<i',s[bridge_target]-s['bridge_call_return']),
         target=s[bridge_target])
    for image in images:
        require(image_binding.section_bytes(image,base,len(code))==code,
                'callback frame/save/alignment/bridge transport bytes changed')
    dispatch_names={'callback_dispatch_arguments_site','callback_dispatch_call_site',
        'callback_dispatch_call_return','callback_dispatch_action_site',
        'callback_dispatch_action_return','callback_dispatch_guard_return',DISPATCH_EXPORT}
    for available in (set(s),*(set(image['symbols']) for image in images)):
        present_dispatch=dispatch_names&available
        require(not present_dispatch or present_dispatch==dispatch_names, 'partial callback dispatch symbols')
        actual_dispatch_kind=DISPATCH_KINDS[1] if present_dispatch else DISPATCH_KINDS[0]
        require(actual_dispatch_kind==expected_dispatch_kind,
                'actual callback selection differs from explicitly requested dispatch kind')
    dispatch_transport=None
    if expected_dispatch_kind==DISPATCH_KINDS[1]:
        dispatch_transport,comparison,exit_branch,refusal=bind_dispatch_selection(images,s,instructions,callback_exit=callback_exit,frame=frame,frame_observe=frame_observe)
    else:
        comparison=instructions.get(s['bridge_call_return'])
        require(comparison is not None and comparison.raw==bytes.fromhex('83 f8 10') and
                comparison.operation=='cmp' and compact(comparison.operands)=='eax,0x10',
                'terminal selection is not the original u32 status-16 comparison')
        exit_branch=instructions.get(comparison.following)
        require(exit_branch is not None and exit_branch.operation=='je' and
                stack.direct_target(exit_branch)==s['process_exit'], 'terminal branch target changed')
        check=instructions.get(exit_branch.following)
        require(check is not None and check.raw==bytes.fromhex('85 c0') and
                check.operation=='test' and compact(check.operands)=='eax,eax', 'bridge refusal test changed')
        refusal=instructions.get(check.following)
        require(refusal is not None and refusal.operation=='jne' and
                stack.direct_target(refusal)==s['fatal_status'], 'bridge refusal branch target changed')
    terminal=stack.direct_target(exit_branch)
    if 'callback_halt_site' in s:
        require(direct and s['boot_flow_end']==base<s['bridge_call_site']<s['bridge_call_return']<
                s['trap_0']<terminal<s['native_disk_init_callback_frame'], 'native callback text ordering changed')
    else:
        require(s['boot_flow_end']==base<s['bridge_call_site']<s['bridge_call_return']<
                s['process_exit']<s['process_halt']<s['trap_0'], 'callback/exit text ordering changed')
    before_call=capture['callback_entry_debt']+derived
    require(derived==8*len(saved)+8 and before_call%16==0, 'callback ABI stack alignment changed')
    require(before_call==(176 if direct else 224), 'derived current callback checkpoint changed')
    spills=sum(parts[name]['stack_change'] for name in ('ingress_rsp','ingress_frame') if name in parts)
    require(spills==(16 if 'callback_ingress_arguments_site' in s else 0) and (before_call+spills)%16==0,
            'callback scalar stack transport changed')
    result=dict(site=base,bytes=len(code),hex=code.hex(),parts=parts,
        observation_kind=kind,observer_call=observer_call,
        observer_scalar_frame=s['syscall_top']-capture['captured_frame_bytes'],
        observer_scalar_rsp=s['syscall_top']-before_call,
        capture_entry_debt=capture['callback_entry_debt'],callback_local_bytes=derived,
        derived_before_native_call_bytes=before_call+spills,bridge_call=s['bridge_call_site'],
        bridge_return=s['bridge_call_return'],bridge_export=bridge_target,
        terminal_compare=dict(address=comparison.address,hex=comparison.raw.hex()),
        terminal_branch=dict(address=exit_branch.address,hex=exit_branch.raw.hex(),target=terminal),
        refusal_branch=dict(address=refusal.address,hex=refusal.raw.hex(),target=s['fatal_status']),
        raw_frame=dict(address=s['syscall_top']-capture['captured_frame_bytes'],bytes=160,
            upper_exclusive=s['syscall_top'],separate_from_callback_and_native_frames=True),
        live_frame_root_is_intentionally_inside_owned_capture_prefix=True,
        callback_return_address_and_callee_saves_outside_raw_frame=True)
    if spills:
        result.update(ingress_stack_bytes=spills, restored_after_native_call_bytes=before_call)
    if dispatch_transport is not None:
        target=DISPATCH_EXPORT
        if callback_exit:
            import disk_init_callback_exit as completion
            target=completion.SYMBOL
        if frame:
            target=bridge_target
        result.update(dispatch_kind=expected_dispatch_kind,dispatch_transport=dispatch_transport,
            dispatch_call=dict(address=s['callback_dispatch_call_site'],
                return_site=s['callback_dispatch_call_return'],target=s[target],target_name=target))
    return result


def bind_exit(images,s,expected_kind,*,nested_publication=None):
    require(expected_kind in KINDS, 'unknown requested syscall-exit proof kind')
    new_names={'exit_publish_arguments_site','exit_publish_call_site',
               'exit_publish_call_return','exit_publish_guard_return',PUBLISHER_EXPORT}
    if nested_publication is not None:
        require(not (new_names-{PUBLISHER_EXPORT})&set(s), 'obsolete exit publication caller')
        new_names={PUBLISHER_EXPORT}
    present=new_names&set(s)
    require(not present or present==new_names, 'partial HIA exit publication symbols')
    kind=KINDS[1] if present else KINDS[0]
    require(kind==expected_kind, 'actual exit path differs from explicitly requested proof kind')
    tail=frame_contract.transferred(s)
    halt=tail or 'callback_halt_site' in s
    if halt:
        import framecall_contract as contract
        require(nested_publication is not None and kind==KINDS[1], 'native halt without publication')
        base=contract.halt_site(s)
    else:
        base=s['process_exit']
    code,parts,emit,rip=sequence(base)
    call=None
    if kind==KINDS[0]:
        rip('load_exit_status',bytes.fromhex('48 8b 05'),s['process_state']+8)
        rip('publish_exit_status',bytes.fromhex('48 89 05'),s['runtime_state']+216)
        rip('load_terminating_syscall',bytes.fromhex('48 8b 05'),s['process_state']+16)
        rip('publish_terminating_syscall',bytes.fromhex('48 89 05'),s['runtime_state']+224)
        rip('publish_phase16',bytes.fromhex('48 c7 05'),s['runtime_state']+16,struct.pack('<I',16))
    elif nested_publication is not None:
        call=nested_publication
    else:
        require(s['exit_publish_arguments_site']==base, 'HIA exit arguments do not start at terminal branch')
        rip('process_root',bytes.fromhex('48 8d 3d'),s['process_state'])
        emit('process_length',b'\xbe'+struct.pack('<I',32))
        rip('runtime_root',bytes.fromhex('48 8d 15'),s['exec_fetch_context'])
        emit('runtime_length',b'\xb9'+struct.pack('<I',512))
        require(len(code)==24 and base+len(code)==s['exit_publish_call_site'] and
                s['exit_publish_call_return']==s['exit_publish_call_site']+5, 'HIA exit call boundary changed')
        call=dict(address=s['exit_publish_call_site'],return_site=s['exit_publish_call_return'],
                  target=s[PUBLISHER_EXPORT],target_name=PUBLISHER_EXPORT)
        emit('native_publication',b'\xe8'+struct.pack('<i',call['target']-call['return_site']))
        guard=b'\x48\x85\xc0\x0f\x85'+struct.pack('<i',s['fatal_status']-(call['return_site']+9))
        emit('publication_refusal_guard',guard)
        require(base+len(code)==s['exit_publish_guard_return'], 'full-u64 publication guard boundary changed')
    emit('disable_interrupts',b'\xfa')
    require(base+len(code)==(base+1 if halt else s['process_halt']), 'terminal CLI/halt adjacency changed')
    emit('halt',b'\xf4')
    emit('repeat_halt',bytes.fromhex('eb fd'))
    if halt:
        require(base+len(code)==contract.halt_origin(s)+0x966 and
                (s['boot_flow_end'] if native_callback.direct(s) else s['callback_transfer_site']+5 if tail else s['callback_finish_return_end'])==s['trap_0'],
                'native callback halt boundary differs')
    else:
        require(base+len(code)==s['trap_0'], 'exit terminal has unbound bytes before trap stubs')
    for image in images:
        require(image_binding.section_bytes(image,base,len(code))==code, 'terminal exit instruction bytes changed')
    return dict(kind=kind,site=base,end=base+len(code),hex=code.hex(),parts=parts,call=call,
        status_bits=64 if call else None,ordinary_publication_only=bool(call),
        cli_retained=True,halt_retained=True,returns_to_user=False)


def bind_relevant_symbols(images,physical,expected_kind,expected_callback_kind,callback_kind='legacy',*,launch=False,callback_exit=False,frame=False,frame_observe=False,entrycall=False):
    s=physical['symbols']
    if ('stop_transfer_site' in s or 'trap_direct_end' in s):
        import disk_init_stop_transfer as transfer
        require(('bootpair_site' in s or 'boot_transfer_site' in s) and ('stopvector_site' in s or transfer.contract.gated(s)), 'stop transfer without boot pair')
        checked=transfer.bind_symbols(images,physical)
    else:
        checked=image_binding.bind_symbols(images,physical,FAULT_CAPTURE_KIND)
    names={'process_exit','process_halt','process_state','frame_bridge_context','frame_bridge_context_end',
        'system_context','system_context_end','user_context','user_context_end','initial_frame',
        'user_context_request','user_context_guard_return','gs_descriptor','captured_frame',
        'syscall_start_arguments_site',SYSCALL_START_EXPORT,
        'timer_activate_arguments_site','enter_call_site','bridge_arguments_site','bridge_call_site','bridge_call_return',
        'native_vfs_syscall_gs','native_syscall_setup',CAPTURE_EXPORT,BRIDGE_EXPORT}
    if entrycall:
        names.remove('enter_call_site')
        names.update(('enter_call_return','stop_outcome_returned','native_disk_init_user_entry','native_enter_user'))
    if launch:
        names.update(('launch_arguments_site','timer_fixed_roots','timer_handoff_arguments_site',
            'timer_handoff_call_site','timer_handoff_call_return','native_disk_init_timer_handoff',
            'native_disk_init_timer_start','timer_start_state','irq_state','irq_top','gdt','syscall_top',
            'pmm_init_state','runtime_state',native_callback.name(s),'fatal_status','boot_flow_end'))
    else:
        names.update(('syscall_start_call_site','syscall_start_call_return','syscall_start_guard_return'))
    if 'boot_transfer_site' in s:
        require(launch and entrycall and ('stop_transfer_site' in s or 'trap_direct_end' in s), 'terminal boot profile differs')
        names -= {'timer_handoff_call_site', 'timer_handoff_call_return', 'enter_call_return', 'stop_outcome_returned'}
        names.add('boot_transfer_site')
    if callback_exit:
        import disk_init_callback_exit as completion
        names.update((completion.SYMBOL,PUBLISHER_EXPORT,'runtime_state','exec_fetch_context','syscall_stack'))
    elif expected_kind==KINDS[1]:
        names.update(('exit_publish_arguments_site','exit_publish_call_site',
                      'exit_publish_call_return','exit_publish_guard_return',PUBLISHER_EXPORT))
    if expected_callback_kind==CALLBACK_KINDS[1]:
        names.update(('callback_observe_arguments_site','callback_observe_call_site',
                      'callback_observe_call_return','callback_observe_guard_return',OBSERVER_EXPORT))
    if dispatch_kind(callback_kind)==DISPATCH_KINDS[1]:
        names.update(('callback_dispatch_arguments_site','callback_dispatch_call_site',
            'callback_dispatch_call_return','callback_dispatch_action_site',
            'callback_dispatch_action_return','callback_dispatch_guard_return',
            'callback_finish_restore_frame_site',DISPATCH_EXPORT,DISPATCH_PROVIDER))
    if frame:
        import disk_init_callback_frame as delivery
        names.add(delivery.contract.SYMBOL)
        if frame_observe:
            names-={'callback_observe_call_site','callback_observe_call_return'}
            names.update(delivery.SLOTS)
            if delivery.contract.PAIR in s:
                names.add(delivery.contract.PAIR)
                if 'callback_direct_site' in s:
                    names.add('callback_direct_site')
            if delivery.INGRESS_SITE in s:
                names.update((delivery.INGRESS_SITE,delivery.INGRESS_RELEASE))
    if frame_contract.transferred(s):
        import disk_init_frame_transfer as transport
        obsolete={'process_exit','process_halt'} | transport.REMOVED
        require(frame_observe and frame and 'boot_transfer_site' in s and
                not obsolete & set(s) and all(not obsolete & set(image['symbols']) for image in images),
                'terminal callback retained a call or epilogue')
        names-=obsolete
        if not native_callback.direct(s):
            names.add('callback_transfer_site')
        if not transport.frame.resident(s):
            names.add('callback_framevector_site')
        if transfer.contract.gated(s):
            names.remove('fatal_status')
            names.add(transfer.contract.DIRECT_END if transfer.contract.direct(s) else 'fatal_trap')
    elif 'callback_halt_site' in s:
        obsolete={'process_exit','process_halt'}
        require(frame_observe and frame and 'callback_direct_site' in s and
                not obsolete & set(s) and all(not obsolete & set(image['symbols']) for image in images),
                'terminal callback still has assembly exit labels')
        names-=obsolete
        names.add('callback_halt_site')
    require(names<=set(s), 'missing syscall exit symbol')
    for image in images:
        require(names<=set(image['symbols']) and
                all(image['symbols'][name]['value']==s[name] for name in names),
                'syscall exit symbol receipt differs from actual ELF')
        require(bool(PUBLISHER_EXPORT in image['symbols'])==(expected_kind==KINDS[1]),
                'legacy proof cannot hide an actual HIA publisher')
        require(bool(OBSERVER_EXPORT in image['symbols'])==(expected_callback_kind==CALLBACK_KINDS[1]),
                'legacy callback proof cannot hide an actual HIA observer')
        data_names={'process_state','frame_bridge_context','frame_bridge_context_end',
            'system_context','system_context_end','user_context','user_context_end',
            'initial_frame','user_context_request','gs_descriptor','captured_frame'}
        if callback_exit:
            data_names.update(('runtime_state','exec_fetch_context','syscall_stack'))
        if frame_observe:
            data_names.update(delivery.SLOTS)
        if launch:
            for section,roots in (('.data',('gdt','runtime_state')),
                    ('.bss',('timer_start_state','irq_state','irq_top','syscall_top','pmm_init_state'))):
                require(all(image['symbols'][name]['section']==image['sections'][section]['index'] for name in roots),
                        'launch data label moved outside its storage section')
                data_names.update(roots)
        require(all(image['symbols'][name]['section']==image['sections']['.text']['index']
                    for name in names-data_names), 'syscall control label moved outside loaded text')
        require(image['symbols']['user_context_request']['section']==image['sections']['.rodata']['index'],
                'context request symbol is not in readonly data')
    checked.update({name:s[name] for name in sorted(names)})
    return checked


def prove(executable,physical_binding,*,expected_exit_kind=KINDS[1],expected_callback_kind=CALLBACK_KINDS[1],callback_kind='legacy',launch=False,callback_exit=False,usercopy_sha256=None,frame_observe=False,prepared=False,entrycall=False,ingress=False,framevector=False):
    """Prove a verified exact image; legacy baseline mode is always explicit."""
    frame=usercopy_sha256 is not None
    require(type(framevector) is bool and framevector==('callback_words' in physical_binding['symbols'])
            and (not framevector or (frame_observe and not ingress)), 'callback vector selection differs')
    require(type(ingress) is bool and ingress==('callback_ingress_arguments_site' in physical_binding['symbols'])
            and (not ingress or frame_observe), 'callback ingress selection differs')
    require(type(entrycall) is bool and (not entrycall or prepared), 'entry requires user preparation')
    require(type(prepared) is bool and (not prepared or launch), 'prepared user entry requires launch')
    require(type(frame_observe) is bool and (not frame_observe or (frame and expected_callback_kind==CALLBACK_KINDS[1])),
            'frame observation requires the callback frame and HIA observer')
    require(not frame or (callback_exit and type(usercopy_sha256) is str and len(usercopy_sha256)==64 and
            all(c in '0123456789abcdef' for c in usercopy_sha256)), 'frame requires exact usercopy digest and callback exit')
    require(type(launch) is bool and (not launch or callback_kind=='native-dispatch'), 'invalid launch profile')
    require(type(callback_exit) is bool and (not callback_exit or
            (callback_kind=='native-dispatch' and expected_exit_kind==KINDS[1])),
            'callback exit requires native dispatch and an ordinary HIA publisher')
    require(expected_exit_kind in KINDS, 'unsupported explicit exit proof kind')
    require(expected_callback_kind in CALLBACK_KINDS, 'unsupported explicit callback proof kind')
    expected_dispatch_kind=dispatch_kind(callback_kind)
    source_before={str(path.relative_to(ROOT)):identity(path)
        for path in sorted(source_paths(callback_kind=callback_kind,launch=launch,callback_exit=callback_exit,frame=frame,frame_observe=frame_observe,prepared=prepared,entrycall=entrycall,ingress=ingress,framevector=framevector))}
    policy=load_policy();s=physical_binding['symbols']
    before_digest=sha(json.dumps(dict(executable=executable,physical=physical_binding,
        expected_exit_kind=expected_exit_kind,expected_callback_kind=expected_callback_kind,
        expected_dispatch_kind=expected_dispatch_kind),sort_keys=True,separators=(',',':')).encode())
    images,raw_images,rows=image_binding.bind_images(executable,s)
    symbols=bind_relevant_symbols(images,physical_binding,expected_exit_kind,expected_callback_kind,callback_kind,
        launch=launch,callback_exit=callback_exit,frame=frame,frame_observe=frame_observe,entrycall=entrycall)
    physical=bind_physical(images,physical_binding,frame_observe=frame_observe)
    haltstop=('stop_transfer_site' in s or 'trap_direct_end' in s)
    if haltstop:
        import disk_init_stop_transfer as transfer
        spans,names,bound_text=transfer.bind_native(images,rows,s)
    else:
        spans,names,bound_text=image_binding.bind_native(images,rows,s)
    bound_objects=bind_original_objects(images,rows,s)
    capture_release=bind_capture_lock(rows,policy)
    setup=bind_setup(images,s,launch_rows=rows if launch else None,prepared=prepared,entrycall=entrycall)
    critical={}
    for name in ('native_vfs_syscall_gs','native_syscall_setup',BRIDGE_EXPORT,SYSCALL_START_EXPORT):
        selected=[row for row in bound_objects if name in row['exports']]
        require(len(selected)==1, 'required syscall provider is not uniquely bound: '+name)
        critical[name]=selected[0]
    if expected_dispatch_kind==DISPATCH_KINDS[1]:
        critical.update(bind_dispatch_objects(bound_objects,s))
    objdump_name=shutil.which('objdump')
    require(objdump_name is not None, 'objdump is required for syscall stack proof')
    objdump=Path(objdump_name).resolve()
    decoder_before=identity(objdump);python_before=identity(Path(sys.executable).resolve())
    section=images[0]['sections']['.text']
    start=s['trap_0' if native_callback.direct(s) else 'syscall_callback'];end=section['address']+section['size']
    instructions=stack.decode(image_binding.section_bytes(images[0],start,end-start),start,objdump)
    capture=capture_entry(instructions,s)
    nested_publication=None
    if callback_exit:
        import disk_init_callback_exit as completion
        selected,nested_publication=completion.bind_owners(images,s,bound_objects,frame=frame)
        critical.update(selected)
        if frame:
            import disk_init_callback_frame as delivery
            critical.update(delivery.bind_owners(images,s,bound_objects,usercopy_sha256,observe=frame_observe))
    callback=bind_callback(images,s,capture,instructions,expected_callback_kind,callback_kind,
        callback_exit=callback_exit,frame=frame,frame_observe=frame_observe)
    if frame_observe:
        owner=critical[delivery.contract.SYMBOL]
        call=owner['relocations'][0]
        require(call['target']==OBSERVER_EXPORT, 'observer is not the first frame call')
        site=owner['text_base']+call['offset']-1
        callback['observer_call']=dict(address=site,return_site=site+5,target=s[OBSERVER_EXPORT],
            target_name=OBSERVER_EXPORT,caller=delivery.contract.SYMBOL)
    exit_binding=bind_exit(images,s,expected_exit_kind,nested_publication=nested_publication)
    tail=frame_contract.transferred(s)
    debt=callback['derived_before_native_transfer_bytes' if tail else 'derived_before_native_call_bytes']
    spills=callback.get('ingress_stack_bytes',0)
    direct=tail or 'callback_direct_site' in s
    dispatch_word=0 if tail else 8
    alignment=8 if tail else 0
    omitted=8*len(SAVED) if direct else 0
    require(not direct or (framevector and (tail or delivery.contract.PAIR in s) and omitted==48 and debt+alignment==176),
            'direct callback stack contract differs')
    require(debt-spills+omitted+alignment==policy['expected_derived_callback_debt'] and spills==(16 if ingress else 0),
            'callback debt differs from checked policy')
    arguments={}
    if ingress:
        # The exact bound wrapper pushes RBP and reserves 144 bytes.
        # The two incoming words sit above saved RBP and the return PC.
        site=s[delivery.contract.SYMBOL]
        arguments={site+0x47:(site,152,16),site+0x55:(site,152,24)}
    analyzer=stack.Analyzer(instructions,spans,s,-1,262144-debt,argument_sites=arguments)
    observer=None
    if callback['observer_call'] is not None:
        observer=analyzer.function(s[OBSERVER_EXPORT])
        require(observer['return_sites']>0, 'ordinary callback observer cannot return')
    bridge=analyzer.function(s[BRIDGE_EXPORT])
    require(bridge['return_sites']>0, 'current bridge has no normal return to the terminal selector')
    dispatch=None
    if expected_dispatch_kind==DISPATCH_KINDS[1]:
        dispatch=analyze_dispatch(analyzer,s,critical)
        if callback_exit:
            dispatch=completion.analyze(analyzer,s,critical[completion.SYMBOL],dispatch)
            if frame:
                dispatch=delivery.analyze(analyzer,s,critical[delivery.contract.SYMBOL],dispatch,observe=frame_observe)
    publisher=None
    if exit_binding['call'] is not None:
        publisher=analyzer.function(s[PUBLISHER_EXPORT])
        require(publisher['return_sites']>0, 'ordinary exit publisher cannot return')
    faultgate=haltstop and transfer.contract.gated(s)
    if faultgate:
        require(tail and analyzer.gate_proof and not analyzer.gate_proof['fault'] and
                not analyzer.gate_proof['additional_bytes'], 'callback entered the IST1 save sequence')
        callback['ist1']=analyzer.gate_proof
    else:
        # A publication refusal reaches fatal_status on this same syscall stack,
        # without the hardware/stub/GPR debt of the separate IST1 fault path.
        require(image_binding.section_bytes(images[0],s['fatal_status'],1)==b'\xfa' and
                (haltstop or image_binding.section_bytes(images[0],s['halt_forever'],4)==bytes.fromhex('fa f4 eb fc')),
                'same-stack fail-stop envelope changed')
    stopvector=faultgate or 'stopvector_site' in s
    if stopvector:
        import disk_init_fault_stop as nested
        require(framevector and debt+omitted+alignment==224 and spills==0 and s['syscall_top']%16==0,
                'unaligned callback stop convention')
        for image in images:
            nested.bind(image,s)
    if tail:
        require(haltstop and dispatch and len(dispatch.get('transfers',()))==1, 'missing callback refusal')
        refusal=dispatch['transfers'][0]
        refusal_debt=40 if delivery.contract.resident(s) else 8
        require(refusal['target']==s['native_disk_init_stop_start'] and refusal['caller_debt']==refusal_debt
                and refusal['return_address_bytes']==0, 'callback refusal target or debt changed')
        stop_target=refusal['target']
        fatal=analyzer.function(stop_target)
        require(fatal['return_sites']==0 and refusal['bound']==refusal_debt+fatal['bytes'], 'callback stop returned')
    else:
        fatal=analyzer.function(s['fatal_status'],'boot')
    if haltstop and not tail:
        require(fatal['return_sites']==0 and not fatal['calls'], 'terminal refusal returned or made a call')
        stop_target=transfer.edge(fatal,s)['target']
    elif not tail:
        require(fatal['return_sites']==0 and len(fatal['calls'])==1 and
                fatal['calls'][0]['address']==s['stop_report_call_site'] and
                fatal['calls'][0]['caller_debt']==(0 if stopvector else 16), 'same-stack stop-report envelope changed')
        stop_target=fatal['calls'][0]['target']
    require(names.get(stop_target) in ('native_disk_init_stop_report','native_disk_init_stop_start'),
            'same-stack refusal calls an unqualified stop target')
    reached=set();pending=[stop_target]
    while pending:
        address=pending.pop()
        if address in reached:continue
        reached.add(address)
        node=analyzer.functions[(address,'native')]
        pending.extend(call['target'] for call in node['calls'])
        pending.extend(edge['target'] for edge in node.get('transfers', ()))
    require(s['native_disk_init_stop_report'] in reached, 'same-stack refusal lost the original stop reporter')
    require(analyzer.argument_loads==set(arguments), 'live callback input loads changed')
    if ingress:
        callback['ingress_argument_reads']=sorted(arguments)
    if framevector:
        base=s[delivery.contract.SYMBOL]
        fixed=delivery.contract.resident(s)
        loads=[base+(0x23 if tail and not fixed else 0x15)+i*14 for i in range(5)]
        require(not arguments and spills==0 and all(address in analyzer.decoded_reachable for address in loads),
                'frame vector load unreachable or extra argument spills')
        if fixed:
            require(all(instructions[address].raw==bytes.fromhex('48 c7 c0')+struct.pack('<i',value)
                        for address,value in zip(loads,delivery.contract.CAPTURE_WORDS,strict=True)) and
                    set(analyzer.failure_views)<=analyzer.decoded_reachable,
                    'resident callback inputs or refusal views changed')
            callback['resident_views']=loads
            callback['refusal_views']=sorted(analyzer.failure_views)
        else:
            callback['framevector_reads']=loads
        if tail or delivery.contract.PAIR in s:
            result=[base+0x90,base+0x97] if tail and not fixed else [base+0x82,base+0x89]
            require(all(address in analyzer.decoded_reachable for address in result) and
                    (tail or s['callback_finish_restore_return']==s['callback_finish_restore_frame_site']),
                    'unreachable pair load or obsolete recovery read')
            callback['result_reads']=result
            if direct:
                if tail:
                    import disk_init_frame_transfer as leaf
                else:
                    import disk_init_direct_frame as leaf
                callback['direct_frame']=leaf.audit(analyzer,instructions,s,capture,SAVED)
                if tail or delivery.contract.HALT in s:
                    origin=delivery.contract.halt_origin(s)
                    sites=[origin+i for i in (0x8da,0x900,0x91a,0x920,0x925,0x962,0x963,0x964,0x966)]
                    require(set(sites)<=analyzer.decoded_reachable and
                            stack.direct_target(instructions[sites[-2]])==sites[-3],
                            'terminal callback or ordinary return path unreachable')
                    callback['native_halt']=dict(decision=sites[1],terminal=sites[5],halt=sites[6],
                                                 repeat=sites[7],return_path=sites[4],action=16)
    require(not analyzer.handoff_sites, 'syscall-exit native path reaches an unmodeled stack handoff')
    bounds=dict(capture_and_guard=capture['maximum_before_callback'],
        callback_prefix=debt,callback_observation=debt+(8+observer['bytes'] if observer else 0),
        bridge_call=debt+8+bridge['bytes'],
        terminal_publication=debt+(8+publisher['bytes'] if publisher else 0),
        same_stack_fail_stop=debt-spills+(refusal_debt if tail else alignment)+fatal['bytes'])
    if dispatch is not None:bounds['callback_dispatch']=debt+dispatch_word+dispatch['bytes']
    if callback_exit:
        # The caller and its private frame stay live across publication.
        bounds['terminal_publication']=bounds['callback_dispatch']
        if frame:
            bounds['bridge_call']=bounds['callback_dispatch']
            if frame_observe:
                bounds['callback_observation']=bounds['callback_dispatch']
    maximum=max(bounds.values())
    required=maximum*policy['minimum_capacity_multiple']+policy['additional_reserve_bytes']
    require(required<=262144, 'syscall stack lacks the unchanged transitive-bound margin')
    require(identity(objdump)==decoder_before and identity(Path(sys.executable).resolve())==python_before,
            'syscall proof decoder/interpreter changed')
    require({str(path.relative_to(ROOT)) for path in source_paths(callback_kind=callback_kind,launch=launch,callback_exit=callback_exit,frame=frame,frame_observe=frame_observe,prepared=prepared,entrycall=entrycall,ingress=ingress,framevector=framevector)}==set(source_before),
            'syscall checker input inventory changed')
    for relative,receipt in source_before.items():
        require(identity(ROOT/relative)==receipt, 'syscall checker/source/policy changed during proof')
    for row in bound_objects:
        require(identity(row['object']['path'])==row['object'], 'native object changed during syscall proof')
    for key,raw in zip(('linked','image'),raw_images,strict=True):
        require(Path(executable[key]['path']).read_bytes()==raw, 'syscall image changed during proof')
    require(sha(json.dumps(dict(executable=executable,physical=physical_binding,
        expected_exit_kind=expected_exit_kind,expected_callback_kind=expected_callback_kind,
        expected_dispatch_kind=expected_dispatch_kind),sort_keys=True,separators=(',',':')).encode())==before_digest,
        'syscall input receipt changed during proof')
    functions=[dict(row,name=names.get(address,'fatal_status' if address==s.get('fatal_status') else 'function@'+hex(address)))
        for (address,mode),row in sorted(analyzer.functions.items())]
    result=dict(schema='heptakernel.disk-init-syscall-exit-stack-proof.v2',status='PASS',
        scope=policy['scope'],expected_exit_kind=expected_exit_kind,actual_exit_kind=exit_binding['kind'],
        expected_callback_kind=expected_callback_kind,actual_callback_kind=callback['observation_kind'],
        required_fault_capture_kind=FAULT_CAPTURE_KIND,
        baseline_runtime_verification_required=True,configured_stack_bytes=262144,evaluated_stack_bytes=262144,
        hardware_stack_bytes=0,initial_stack_bytes=debt,initial_stack_bytes_derived_from_actual_instructions=True,
        captured_frame_bytes=capture['captured_frame_bytes'],callback_entry_debt=capture['callback_entry_debt'],
        callback_local_bytes=callback['callback_local_bytes'],
        observer_transitive_bound_bytes=observer['bytes'] if observer else 0,
        bridge_transitive_bound_bytes=bridge['bytes'],
        publisher_transitive_bound_bytes=publisher['bytes'] if publisher else 0,
        fatal_transitive_bound_bytes=fatal['bytes'],component_bounds=bounds,
        maximum_stack_bytes=maximum,required_stack_bytes=required,
        minimum_capacity_multiple=3,additional_reserve_bytes=4096,unused_stack_bytes=262144-maximum,
        syscall_stack_address=s['syscall_stack'],syscall_top_address=s['syscall_top'],
        entry=capture,callback=callback,exit_binding=exit_binding,msr_setup=setup,
        capture_release=capture_release,critical_original_providers=critical,
        physical_binding=physical,relevant_symbol_binding=symbols,
        native_regions=len(spans),complete_native_text_binding=bound_text,
        complete_raw_object_binding=bound_objects,all_original_objects_reread=True,
        complete_loaded_text_sha256=sha(section['data']),
        actual_PT_LOAD_bytes_bound=True,native_rows_equal_in_both_images=True,
        functions=functions,reachable_functions=len(functions),
        native_reachable_instructions=len(analyzer.decoded_reachable),
        synchronous_trap_sites=sorted(analyzer.trap_sites),further_exception_is_precondition_violation=True,
        explicit_resolved_indirect_callbacks=1,unresolved_indirect_calls=0,recursive_calls=0,
        unknown_instructions=0,unknown_stack_mutations=0,inconsistent_stack_merges=0,
        all_reachable_native_calls_analyzed=True,return_addresses_included=True,
        unchanged_boot_and_fault_analyzer=True,old_stack_reservations_unchanged=True,
        raw_frame_root_preserves_parent_call_frame=True,
        same_stack_fail_stop_bound=True,original_stop_report_reachable=True,
        ordinary_user_return_qualified=False,irq_or_nested_entry_qualified=False,
        fred_or_shadow_stack_qualified=False,runtime_qualified=False,guest_executions=0,
        privileged_host_executions=0,changed_image_executions=0,full_linux_acceptance='HOLD',
        preconditions=policy['preconditions'],limitations=policy['limitations'],
        images={key:executable[key] for key in ('linked','image')},
        decoder=decoder_before,interpreter=python_before,source_inputs=source_before,
        checker=source_before[str(Path(__file__).resolve().relative_to(ROOT))],
        policy=source_before[str(POLICY.relative_to(ROOT))],all_inputs_reread=True)
    if dispatch is not None:
        result.update(schema='heptakernel.disk-init-syscall-exit-stack-proof.v3',
            callback_kind=callback_kind,
            expected_dispatch_kind=expected_dispatch_kind,actual_dispatch_kind=callback['dispatch_kind'],
            dispatch_transitive_bound_bytes=dispatch['bytes'],dispatch_peak_stack_bytes=bounds['callback_dispatch'],
            dispatch_provider_call=dispatch['provider_call'],
            dispatch_complete_original_provider_chain_bound=True)
    return result


def qualify(runtime_report,*,expected_exit_kind=KINDS[1],expected_callback_kind=CALLBACK_KINDS[1],callback_kind='legacy'):
    import build_disk_init_runtime as runtime
    runtime_report=Path(runtime_report).resolve();raw=runtime_report.read_bytes()
    verified=runtime.verify_runtime(runtime_report)
    result=prove(verified['executable'],verified['physical_binding'],expected_exit_kind=expected_exit_kind,
                 expected_callback_kind=expected_callback_kind,callback_kind=callback_kind)
    require(runtime_report.read_bytes()==raw, 'runtime report changed during syscall proof')
    for relative,receipt in verified['source_inputs'].items():
        require(identity(ROOT/relative)==receipt, 'runtime source changed during syscall qualification')
        require(sha((Path(verified['output'])/'inputs'/relative).read_bytes())==receipt['sha256'],
                'retained runtime source changed during syscall qualification')
    for receipt in verified['tools'].values():
        require(identity(receipt['path'])==receipt, 'runtime tool changed during syscall qualification')
    result.update(original_runtime_verified=True,runtime_report=identity(runtime_report),
                  original_runtime_source_and_tool_receipts_reread=True)
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime-report',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--exit-kind',choices=KINDS,default=KINDS[1])
    parser.add_argument('--callback-kind',choices=CALLBACK_KINDS,default=CALLBACK_KINDS[1])
    parser.add_argument('--dispatch-kind',choices=CALLBACK_MODES,default='legacy')
    args=parser.parse_args()
    schema='heptakernel.disk-init-syscall-exit-stack-proof.v'+('3' if args.dispatch_kind=='native-dispatch' else '2')
    result=dict(schema=schema,status='FAIL',
        runtime_qualified=False,guest_executions=0,full_linux_acceptance='HOLD')
    try:
        result=qualify(args.runtime_report,expected_exit_kind=args.exit_kind,expected_callback_kind=args.callback_kind,
                       callback_kind=args.dispatch_kind)
    except BaseException as error:
        result.update(status='FAIL',error=repr(error));raise
    finally:
        args.output.parent.mkdir(parents=True,exist_ok=True)
        args.output.write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    print(json.dumps({key:result[key] for key in ('status','actual_exit_kind','actual_callback_kind','initial_stack_bytes',
        'maximum_stack_bytes','required_stack_bytes','configured_stack_bytes','guest_executions')}))


if __name__=='__main__':
    main()
