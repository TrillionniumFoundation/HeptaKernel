#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bound the current CPL3 SYSCALL callback and architectural return on its existing stack.

This is an additional exact-image proof. The complete runtime verifier still
owns native admission, compiler custody and guest qualification. No original
boot/fault analyzer, compiler lock, capacity or stack reservation is changed.
"""
from __future__ import annotations
import argparse
from collections import Counter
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
import check_disk_init_fault_stack as image_binding
import check_hia_kernel_tls_stack as tls_stack

sha, identity, elf, require = stack.sha, stack.identity, stack.elf, stack.require
POLICY = ROOT / 'compatibility/disk-init-syscall-exit-stack-abi.json'
CAPTURE_LOCK = ROOT / 'compatibility/hia-syscall-capture-toolchain-lock.json'
CAPTURE_OVERLAY = ROOT / 'tools/hia_syscall_capture_overlay.py'
CAPTURE_EXPORT = 'native_syscall_capture'
BRIDGE_EXPORT = 'native_disk_init_usercopy_frame'
PUBLISHER_EXPORT = 'native_disk_init_exit_publish'
OBSERVER_EXPORT = 'native_disk_init_callback_observe'
OBSERVER_SOURCE = ROOT / 'src/disk_init_callback_observe.hepta'
OBSERVER_ABI = ROOT / 'compatibility/disk-init-callback-observe-abi.json'
FINISH_EXPORT = 'native_disk_init_callback_finish'
FINISH_SOURCE = ROOT / 'src/disk_init_callback_finish.hepta'
FINISH_ABI = ROOT / 'compatibility/disk-init-callback-finish-abi.json'
PUBLISHER_SOURCE = ROOT / 'src/disk_init_exit_publish.hepta'
PUBLISHER_ABI = ROOT / 'compatibility/disk-init-exit-publish-abi.json'
KINDS = ('original-assembly-publication-v1', 'hia-exit-publish-v1')
CALLBACK_KINDS = ('original-assembly-observation-v1', 'hia-callback-observe-v1')
FINISH_KINDS = ('original-assembly-finish-v1', 'hia-callback-finish-v1')
TLS_KINDS = ('no-tls-runtime-v1', 'hia-tls-set-frame-v1', 'hia-tls-get-frame-v1')
GET_EXPORT = 'native_disk_init_tls_get_copyout'
GET_SOURCE = ROOT / 'src/disk_init_tls_get_copyout.hepta'
GET_ABI = ROOT / 'compatibility/disk-init-tls-get-copyout-abi.json'
GET_SYMBOLS = {GET_EXPORT,*(prefix+'_'+suffix for prefix in ('tls_get_legacy','tls_get_owned')
    for suffix in ('arguments_site','call_site','call_return','guard_return'))}
TLS_EXPORTS = ('native_disk_init_tls_active_gs','native_disk_init_tls_authorize','native_disk_init_tls_frame')
TLS_SOURCE = ROOT / 'src/disk_init_tls_frame.hepta'
TLS_ABI = ROOT / 'compatibility/disk-init-tls-frame-abi.json'
TLS_ANALYZER_SHA256 = '5ca7c09a8a166efbf10928fa3de535ea7379de6705738e9b48a2070ecedcd895'
TLS_SYMBOLS = {'tls_context','tls_context_end','tls_active_gs_call_site','tls_active_gs_call_return',
    *(prefix+'_'+suffix for prefix in ('tls_authorize','tls_frame') for suffix in
        ('arguments_site','call_site','call_return','guard_return')),*TLS_EXPORTS}
FAULT_CAPTURE_KIND = 'hia-fault-publish-v1'
GPRS = ('rax','rbx','rcx','rdx','rsi','rdi','rbp','r8','r9','r10','r11','r12','r13','r14','r15')
SAVED = ('rbx','rbp','r12','r13','r14','r15')
HIGH_ALIAS = 0xffff800000000000
SOURCE_HASHES = {
    'src/x86_native_syscall_dispatch.hepta':'1d86f69c360e01992e40c207aa85255c8190736fb65f030b6109fd5b2b962ac6',
    'src/disk_init_syscall_gs.hepta':'15de0aadb1620f36a45c3e4802af4ad2fb5d129ee936ccef39629302659d2d8f',
    'src/disk_init_syscall_setup.hepta':'a8f9e20ee37983bbad734ea7dc8ef68f37716ab48c29b4de1dcd84348d7595a9',
}


def source_paths():
    return set(image_binding.source_paths()) | {
        Path(__file__).resolve(), POLICY, CAPTURE_LOCK, CAPTURE_OVERLAY,
        PUBLISHER_SOURCE, PUBLISHER_ABI, ROOT / 'tests/disk_init_exit_publish_build_support.py',
        OBSERVER_SOURCE, OBSERVER_ABI, ROOT / 'tests/disk_init_callback_observe_build_support.py',
        FINISH_SOURCE, FINISH_ABI, ROOT / 'tests/disk_init_callback_finish_build_support.py',
        TLS_SOURCE, TLS_ABI, GET_SOURCE, GET_ABI, Path(tls_stack.__file__).resolve(),
        ROOT / 'src/disk_init_tls_active_gs.hepta',ROOT / 'compatibility/disk-init-tls-active-gs-abi.json',
        ROOT / 'tools/bootstrap_hia_syscall_capture.py',
        ROOT / 'tests/test_disk_init_syscall_exit_stack.py',
        ROOT / 'docs/native-disk-init-syscall-exit-stack.md',
        *(ROOT / path for path in SOURCE_HASHES)}


def load_policy():
    policy = json.loads(POLICY.read_bytes())
    require(policy['required_fault_capture_kind']==FAULT_CAPTURE_KIND, 'required native fault capture kind changed')
    require(policy['schema']=='heptakernel.disk-init-syscall-exit-stack-abi.v5', 'unknown syscall-exit stack policy')
    require(policy['scope']=="single-BSP legacy CPL3 64-bit SYSCALL through the current callback's normal-return, terminal-exit or fail-stop branch",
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
    require(policy['accepted_finish_kinds']==list(FINISH_KINDS) and
            policy['default_expected_finish_kind']==FINISH_KINDS[1],
            'legacy callback completion must not qualify the HIA finish owner')
    require(policy['finish_root_bytes']==[160,512] and policy['finish_machine_argument_words']==5 and
            policy['finish_scalar_equals_frame_root'] is True and
            policy['finish_status_is_not_returned_frame'] is True,
            'callback finish root or return transport changed')
    require(policy['ordinary_user_return_stack_bound'] is True,
            'ordinary architectural return stack proof is required')
    require(policy['accepted_tls_kinds']==list(TLS_KINDS) and
            policy['default_expected_tls_kind']==TLS_KINDS[0], 'TLS path requires explicit selection')
    require(policy['tls_root_bytes']==1024 and policy['tls_authorize_machine_words']==6 and
            policy['tls_frame_machine_words']==4 and policy['tls_status_bits']==64,
            'TLS root or register contract changed')
    require(policy['tls_transports']==dict(active_gs_call_bytes=5,authorize_arguments_bytes=34,
        authorize_guard_bytes=9,frame_arguments_bytes=24,frame_dispatch_bytes=15), 'TLS transport extents changed')
    require(policy['tls_get_transports']==dict(frame_dispatch_bytes=31,argument_bytes=37,
        call_bytes=5,status_guard_and_finish_bytes=11,direct_call_sites=2,machine_argument_words=6,
        raw_bytes=160,tls_bytes=1024,owned_bytes=122880,legacy_bytes=8192),
        'GET continuation transport extents changed')
    require(policy['tls_get_graph']==dict(objects=5,direct_imports=3,external_calls=4,
        shared_original_provider_roles=['usercopy_plan','ownership','transfer'],
        shared_tls_provider_roles=['arch_plan'],original_tls_graph_disjoint_preserved=True),
        'GET graph/shared-provider contract changed')
    require(policy['tls_analyzer_sha256']==TLS_ANALYZER_SHA256==sha(Path(tls_stack.__file__).read_bytes()),
            'released isolated TLS stack analyzer changed')
    tls=json.loads(TLS_ABI.read_bytes())
    require(tls['schema']=='heptakernel.disk-init-tls-frame-abi.v1' and
            tls['source_sha256']==sha(TLS_SOURCE.read_bytes())==policy['tls_source_sha256'],
            'TLS coordinator source changed')
    require(tls['root_bytes']==1024 and tls['raw_frame_bytes']==160 and tls['process_bytes']==32 and
            tls['token']['offset']==928 and tls['token']['remaining_tail']==[936,88], 'TLS authority layout changed')
    get=json.loads(GET_ABI.read_bytes())
    require(sha(GET_SOURCE.read_bytes())==policy['tls_get_source_sha256'],
            'GET copyout reviewed source changed')
    require(get['source_sha256']==policy['tls_get_source_sha256'],
            'GET copyout source contract changed')
    require(tls['token']['get_owned']==2 and tls['token']['get_legacy']==3 and
        tls['control_returns']['legacy_start']==0x600000 and tls['control_returns']['legacy_bytes']==8192,
        'GET token/legacy route authority changed')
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
    finish=json.loads(FINISH_ABI.read_bytes())
    require(finish['schema']=='heptakernel.disk-init-callback-finish-abi.v1' and
            finish['source_sha256']==sha(FINISH_SOURCE.read_bytes())==
            policy['finish_source_sha256'], 'reviewed callback finish source changed')
    require(finish['export']==FINISH_EXPORT and finish['parameters']==['readbuf','mutbuf','u64'] and
            finish['exact_root_bytes']==[160,512] and finish['public_register_words']==5,
            'callback finish ABI changed')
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
        target=symbols['syscall_callback'],target_from_bound_gs_descriptor=True,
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
            require(wanted[offset-1]==0xe8 and wanted[offset:offset+4]==bytes(4),
                    'native relocation is not an unresolved CALL')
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
            displacement=symbols[name]+addend-row['text_base']-offset
            require(-(1<<31)<=displacement<(1<<31), 'native CALL displacement overflow')
            struct.pack_into('<i',wanted,offset,displacement)
            relocations.append(dict(offset=offset,target=name,address=symbols[name]))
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


def bind_physical(images,physical,expected_tls_kind=TLS_KINDS[0]):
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
    require(expected_tls_kind in TLS_KINDS, 'unknown TLS physical path kind')
    if expected_tls_kind in TLS_KINDS[1:]:
        require(s['tls_context_end']==s['tls_context']+1024 and s['tls_context']%16==0,
                'TLS root extent or alignment changed')
        require(roots['tls_context']==dict(name='tls_context',start=s['tls_context'],
            end=s['tls_context_end'],bytes=1024,kind='mutable'), 'TLS root lacks its exact resident owner')
        views.append(dict(name='tls_context',address=s['tls_context'],bytes=1024,readonly=False))
    else:
        require('tls_context' not in s and 'tls_context' not in roots,
                'legacy syscall proof cannot hide a TLS root')
    spans=sorted((row['address'],row['address']+row['bytes']) for row in views)
    require(all(left[1]<=right[0] for left,right in zip(spans,spans[1:])), 'syscall roots overlap')
    for stack_row in all_roots['stacks']:
        require(all(end<=stack_row['address'] or stack_row['top']<=start for start,end in spans),
                'entry/publication root aliases an active stack')
    request=struct.pack('<10Q',2,s['__kernel_start'],s['__kernel_end'],
        s['syscall_callback'],s['syscall_stack'],s['syscall_top'],s['user_context'],0,
        s['native_disk_init_timer_irq'],s['irq_state'])
    for image in images:
        require(image_binding.section_bytes(image,s['user_context_request'],80,section='.rodata')==request,
                'context constructor request or callback/stack target changed')
    get_views=[]
    if expected_tls_kind==TLS_KINDS[2]:
        require(s['COPY_BASE']==0x600000 and s['user_second']==s['user_first']+4096,
                'GET legacy virtual range or contiguous physical backing changed')
        require(roots['user_first']==dict(name='user_first',start=s['user_first'],
            end=s['user_first']+8192,bytes=8192,kind='copy-window'),
            'GET legacy backing lacks its exact original resident owner')
        for image in images:
            require(image['symbols']['user_first']['value']==s['user_first'] and
                    image['symbols']['user_second']['value']==s['user_second'] and
                    image['symbols']['COPY_BASE']['value']==0x600000,
                    'GET legacy scalar differs between ELF and claimed symbols')
        get_views=[dict(name='owned_work',address=s['system_context'],bytes=122880),
                   dict(name='legacy_work',address=s['user_first'],bytes=8192)]
        for view in get_views:
            a,b=view['address'],view['address']+view['bytes']
            require(b<=s['tls_context'] or s['tls_context_end']<=a,
                    'GET work aliases TLS authority root')
            require(b<=s['syscall_top']-160 or s['syscall_top']<=a,
                    'GET work aliases captured raw frame')
            for stack_row in all_roots['stacks']:
                require(b<=stack_row['address'] or stack_row['top']<=a,
                        'GET work aliases an active stack')
        require(s['system_context_end']<=s['user_first'] or s['user_first']+8192<=s['system_context'],
                'GET owned and legacy work overlap')
    return dict(syscall_stack=dict(address=s['syscall_stack'],top=s['syscall_top'],bytes=262144),
        views=views,all_resident_roots_checked=all_roots['provided_resident_roots_bound'],
        context_request_bytes=80,context_request_sha256=sha(request),
        original_context_constructor_required=True,all_four_stacks_excluded_from_views=True,
        descriptor_and_stack_mapping_requires_successful_original_admission=True,
        get_work_views=get_views,get_owned_parent_contains_original_process_root=bool(get_views),
        get_work_roots_disjoint_from_TLS_raw_and_stacks=bool(get_views),
        get_legacy_page_permissions_require_separate_runtime_admission=bool(get_views))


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


def bind_setup(images,s):
    """Bind actual GS/MSR provider transport and success-only entry sequencing."""
    gs,gs_parts,emit,rip=sequence(s['gs_arguments_site'])
    for name,opcode,target in (('descriptor','48 8d 3d','gs_descriptor'),
            ('callback','48 8d 35','syscall_callback'),('stack_top','48 8d 15','syscall_top')):
        rip(name,bytes.fromhex(opcode),s[target])
    require(s['gs_arguments_site']==s['user_context_guard_return'] and
            s['gs_arguments_site']+len(gs)==s['gs_call_site'], 'GS call arguments are not adjacent')
    gs_call=b'\xe8'+struct.pack('<i',s['native_vfs_syscall_gs']-s['gs_call_return'])
    require(s['gs_call_return']==s['gs_call_site']+5, 'GS call-return boundary changed')
    gs_guard=b'\x48\x85\xc0\x0f\x85'+struct.pack('<i',s['fatal_status']-(s['gs_call_return']+9))
    base=s['gs_call_return']+len(gs_guard)
    setup,setup_parts,emit,rip=sequence(base)
    rip('gdt',bytes.fromhex('48 8d 3d'),s['gdt'])
    rip('native_capture',bytes.fromhex('48 8d 35'),s[CAPTURE_EXPORT])
    emit('high_alias',b'\x48\xb8'+struct.pack('<Q',HIGH_ALIAS))
    emit('add_alias',bytes.fromhex('48 01 c6'))
    emit('old_star',bytes.fromhex('31 d2'))
    emit('old_fmask',bytes.fromhex('31 c9'))
    emit('old_lstar',bytes.fromhex('45 31 c0'))
    emit('old_efer',bytes.fromhex('41 b9')+struct.pack('<I',0xd00))
    require(len(gs)==21 and len(setup)==40 and base+len(setup)==s['setup_call_site'],
            'MSR setup arguments changed')
    require(s['setup_call_return']==s['setup_call_site']+5, 'MSR setup call-return boundary changed')
    setup_call=b'\xe8'+struct.pack('<i',s['native_syscall_setup']-s['setup_call_return'])
    setup_guard=b'\x48\x85\xc0\x0f\x85'+struct.pack('<i',s['fatal_status']-(s['setup_call_return']+9))
    require(s['setup_call_return']+len(setup_guard)==s['timer_start_count_site']<
            s['enter_call_site']<s['boot_flow_end'], 'MSR activation does not precede user entry')
    for image in images:
        for address,wanted in ((s['gs_arguments_site'],bytes(gs)),(s['gs_call_site'],gs_call),
                (s['gs_call_return'],gs_guard),(base,bytes(setup)),(s['setup_call_site'],setup_call),
                (s['setup_call_return'],setup_guard)):
            require(image_binding.section_bytes(image,address,len(wanted))==wanted,
                    'GS/MSR initialization instruction binding failed')
    return dict(gs_arguments=gs_parts,setup_arguments=setup_parts,
        gs_argument_hex=gs.hex(),setup_argument_hex=setup.hex(),
        gs_call_hex=gs_call.hex(),gs_guard_hex=gs_guard.hex(),
        setup_call_hex=setup_call.hex(),setup_guard_hex=setup_guard.hex(),
        lstar=s[CAPTURE_EXPORT]+HIGH_ALIAS,kernel_gs_base=s['gs_descriptor'],
        callback=s['syscall_callback'],kernel_stack_top=s['syscall_top'],
        fmask=292608,if_and_df_cleared_by_original_setup=True,
        unchanged_providers=['native_vfs_syscall_gs','native_syscall_setup'],
        msr_values_require_actual_successful_guest_execution=True)


def bind_tls_callback(images,s,expected_tls_kind=TLS_KINDS[1]):
    """Consume the actual leaf, authority and frame calls without adding debt."""
    require(expected_tls_kind in TLS_KINDS[1:], 'TLS callback kind is not explicitly admitted')
    base=s['tls_active_gs_call_site'];code,parts,emit,rip=sequence(base)
    calls=[]
    def call(prefix,export):
        require(base+len(code)==s[prefix+'_call_site'] and
            s[prefix+'_call_return']==s[prefix+'_call_site']+5, 'TLS direct call boundary changed')
        emit(prefix+'_call',b'\xe8'+struct.pack('<i',s[export]-s[prefix+'_call_return']))
        calls.append(dict(address=s[prefix+'_call_site'],return_site=s[prefix+'_call_return'],
            target=s[export],target_name=export))
    call('tls_active_gs',TLS_EXPORTS[0])
    require(base+len(code)==s['tls_authorize_arguments_site'], 'TLS actual-GS result is not adjacent to authorize')
    emit('observed_active_gs',bytes.fromhex('49 89 c0'))
    rip('authorize_root',bytes.fromhex('48 8d 3d'),s['tls_context'])
    emit('authorize_root_length',b'\xbe'+struct.pack('<I',1024))
    rip('authorize_process',bytes.fromhex('48 8d 15'),s['process_state'])
    emit('authorize_process_length',b'\xb9'+struct.pack('<I',32))
    rip('expected_active_gs',bytes.fromhex('4c 8d 0d'),s['gs_descriptor'])
    require(base+len(code)-s['tls_authorize_arguments_site']==34, 'TLS authority register extent changed')
    call('tls_authorize',TLS_EXPORTS[1])
    emit('authorize_status_guard',b'\x48\x85\xc0\x0f\x85'+
        struct.pack('<i',s['fatal_status']-s['tls_authorize_call_return']-9))
    require(base+len(code)==s['tls_authorize_guard_return']==s['tls_frame_arguments_site'],
            'TLS authority full-u64 success boundary changed')
    rip('frame_root',bytes.fromhex('48 8b 3d'),s['captured_frame'])
    emit('frame_length',b'\xbe'+struct.pack('<I',160))
    rip('frame_tls_root',bytes.fromhex('48 8d 15'),s['tls_context'])
    emit('frame_tls_length',b'\xb9'+struct.pack('<I',1024))
    require(base+len(code)-s['tls_frame_arguments_site']==24, 'TLS raw-frame register extent changed')
    call('tls_frame',TLS_EXPORTS[2])
    emit('frame_full_status',bytes.fromhex('48 85 c0'))
    def near(label,opcode,target):
        emit(label,opcode+struct.pack('<i',target-(base+len(code)+len(opcode)+4)),target=target)
    def short(label,opcode,target):
        displacement=target-(base+len(code)+2)
        require(-128<=displacement<128, 'TLS continuation left its exact short branch range')
        emit(label,opcode+struct.pack('<b',displacement),target=target)
    if expected_tls_kind==TLS_KINDS[1]:
        short('frame_handled_finish',b'\x74',s['callback_finish_arguments_site'])
        emit('frame_unhandled_compare',bytes.fromhex('48 83 f8 01'))
        near('frame_other_status_fatal',b'\x0f\x85',s['fatal_status'])
        require(base+len(code)-s['tls_frame_call_return']==15 and
                base+len(code)==s['tls_frame_guard_return']==s['bridge_arguments_site'],
                'TLS full-u64 dispatch or bridge adjacency changed')
    else:
        near('frame_handled_finish',b'\x0f\x84',s['callback_finish_arguments_site'])
        emit('frame_unhandled_compare',bytes.fromhex('48 83 f8 01'))
        short('frame_unhandled_bridge',b'\x74',s['bridge_arguments_site'])
        emit('frame_get_owned_compare',bytes.fromhex('48 83 f8 02'))
        short('frame_get_owned_branch',b'\x74',s['tls_get_owned_arguments_site'])
        emit('frame_get_legacy_compare',bytes.fromhex('48 83 f8 03'))
        near('frame_other_status_fatal',b'\x0f\x85',s['fatal_status'])
        require(base+len(code)-s['tls_frame_call_return']==31 and
            base+len(code)==s['tls_frame_guard_return']==s['tls_get_legacy_arguments_site'],
            'GET full-u64 dispatch or legacy adjacency changed')
        for prefix,work,length,following in (
            ('tls_get_legacy',s['user_first'],8192,'tls_get_owned_arguments_site'),
            ('tls_get_owned',s['system_context'],122880,'bridge_arguments_site')):
            require(base+len(code)==s[prefix+'_arguments_site'], 'GET argument boundary changed')
            rip(prefix+'_frame',bytes.fromhex('48 8b 3d'),s['captured_frame'])
            emit(prefix+'_frame_bytes',b'\xbe'+struct.pack('<I',160))
            rip(prefix+'_tls',bytes.fromhex('48 8d 15'),s['tls_context'])
            emit(prefix+'_tls_bytes',b'\xb9'+struct.pack('<I',1024))
            rip(prefix+'_work',bytes.fromhex('4c 8d 05'),work)
            emit(prefix+'_work_bytes',bytes.fromhex('41 b9')+struct.pack('<I',length))
            require(base+len(code)-s[prefix+'_arguments_site']==37,
                'GET six-register argument extent changed')
            call(prefix,GET_EXPORT)
            emit(prefix+'_status_guard',b'\x48\x85\xc0\x0f\x85'+
                struct.pack('<i',s['fatal_status']-s[prefix+'_call_return']-9))
            short(prefix+'_handled_finish',b'\xeb',s['callback_finish_arguments_site'])
            require(base+len(code)-s[prefix+'_call_return']==11 and
                base+len(code)==s[prefix+'_guard_return']==s[following],
                'GET zero status/finish or next-block boundary changed')
    for image in images:
        require(image_binding.section_bytes(image,base,len(code))==code,
                'TLS leaf/authority/frame transport or full-width status changed')
    return dict(kind=expected_tls_kind,site=base,end=base+len(code),hex=code.hex(),parts=parts,calls=calls,
        direct_call_sites=5 if expected_tls_kind==TLS_KINDS[2] else 3,status_bits=64,authorize_root_bytes=[1024,32],frame_root_bytes=[160,1024],
        authorize_machine_argument_words=6,frame_machine_argument_words=4,
        actual_active_gs_from_immediately_preceding_hia_leaf=True,expected_gs_is_exact_descriptor_symbol=True,
        handled_zero_target=s['callback_finish_arguments_site'],unhandled_one_target=s['bridge_arguments_site'],
        all_other_status_target=s['fatal_status'],additional_stack_bytes=0,
        captured_frame_slot_reloaded=True,assembly_payload_publications=False,
        get_owned_two_target=s['tls_get_owned_arguments_site'] if expected_tls_kind==TLS_KINDS[2] else None,
        get_legacy_three_target=s['tls_get_legacy_arguments_site'] if expected_tls_kind==TLS_KINDS[2] else None,
        get_full_status_guards_and_finish_bound=expected_tls_kind==TLS_KINDS[2])


def bind_callback(images,s,capture,instructions,expected_callback_kind,expected_tls_kind=TLS_KINDS[0]):
    base=s['syscall_callback'];code,parts,emit,rip=sequence(base)
    derived=0
    for register in SAVED:
        index=stack.REG64.index(register)
        raw=(b'\x41' if index>=8 else b'')+bytes([0x50+index%8])
        emit('push_'+register,raw,stack_change=8);derived+=8
    emit('align_callback',bytes.fromhex('48 83 ec 08'),stack_change=8);derived+=8
    emit('clear_direction',b'\xfc')
    require(expected_callback_kind in CALLBACK_KINDS, 'unknown requested callback observation kind')
    new_names={'callback_observe_arguments_site','callback_observe_call_site',
        'callback_observe_call_return','callback_observe_guard_return',OBSERVER_EXPORT}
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
    require(expected_tls_kind in TLS_KINDS, 'unknown requested TLS callback kind')
    present=TLS_SYMBOLS&set(s)
    require(not present or present==TLS_SYMBOLS, 'partial TLS runtime symbols')
    get_present=GET_SYMBOLS&set(s)
    require(not get_present or get_present==GET_SYMBOLS, 'partial GET runtime symbols')
    require(not get_present or present, 'GET continuation without TLS authority graph')
    actual_tls_kind=TLS_KINDS[2] if get_present else (TLS_KINDS[1] if present else TLS_KINDS[0])
    require(actual_tls_kind==expected_tls_kind, 'actual TLS path differs from explicitly selected kind')
    tls_binding=None
    if actual_tls_kind in TLS_KINDS[1:]:
        require(kind==CALLBACK_KINDS[1] and base+len(code)==s['tls_active_gs_call_site'],
                'TLS calls do not follow successful native frame observation')
        tls_binding=bind_tls_callback(images,s,expected_tls_kind)
        emit('tls_calls_and_dispatch',bytes.fromhex(tls_binding['hex']))
    require(base+len(code)==s['bridge_arguments_site'], 'callback prefix boundary changed')
    rip('bridge_frame',bytes.fromhex('48 8b 3d'),s['captured_frame'])
    emit('bridge_frame_length',b'\xbe'+struct.pack('<I',160))
    emit('bridge_user_window',b'\xba'+struct.pack('<I',0x600000))
    emit('bridge_user_length',b'\xb9'+struct.pack('<I',4096))
    rip('bridge_context',bytes.fromhex('4c 8d 05'),s['system_context'])
    emit('bridge_context_length',bytes.fromhex('41 b9')+struct.pack('<I',122880))
    require(base+len(code)==s['bridge_call_site'] and
            s['bridge_call_return']==s['bridge_call_site']+5, 'native bridge call boundary changed')
    emit('bridge_call',b'\xe8'+struct.pack('<i',s[BRIDGE_EXPORT]-s['bridge_call_return']),
         target=s[BRIDGE_EXPORT])
    for image in images:
        require(image_binding.section_bytes(image,base,len(code))==code,
                'callback frame/save/alignment/bridge transport bytes changed')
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
    require(s['boot_flow_end']==base<s['bridge_call_site']<s['bridge_call_return']<
            s['process_exit']<s['process_halt']<s['trap_0'], 'callback/exit text ordering changed')
    before_call=capture['callback_entry_debt']+derived
    require(derived==8*len(SAVED)+8 and before_call%16==0, 'callback ABI stack alignment changed')
    # 224 is a checked consequence of actual capture and callback bytes, not
    # the starting assumption supplied to the native Analyzer.
    require(before_call==224, 'derived current callback checkpoint changed')
    return dict(site=base,bytes=len(code),hex=code.hex(),parts=parts,
        observation_kind=kind,observer_call=observer_call,tls_kind=actual_tls_kind,tls_binding=tls_binding,
        observer_scalar_frame=s['syscall_top']-capture['captured_frame_bytes'],
        observer_scalar_rsp=s['syscall_top']-before_call,
        capture_entry_debt=capture['callback_entry_debt'],callback_local_bytes=derived,
        derived_before_native_call_bytes=before_call,bridge_call=s['bridge_call_site'],
        bridge_return=s['bridge_call_return'],bridge_export=BRIDGE_EXPORT,
        terminal_compare=dict(address=comparison.address,hex=comparison.raw.hex()),
        terminal_branch=dict(address=exit_branch.address,hex=exit_branch.raw.hex(),target=s['process_exit']),
        refusal_branch=dict(address=refusal.address,hex=refusal.raw.hex(),target=s['fatal_status']),
        normal_continuation=refusal.following,
        raw_frame=dict(address=s['syscall_top']-capture['captured_frame_bytes'],bytes=160,
            upper_exclusive=s['syscall_top'],separate_from_callback_and_native_frames=True),
        live_frame_root_is_intentionally_inside_owned_capture_prefix=True,
        callback_return_address_and_callee_saves_outside_raw_frame=True)


def bind_finish(images,s,capture,callback,expected_finish_kind):
    """Bind every normal callback byte, including restoring RAX to the frame.

    The frame lives above the callback's return address and saved registers.
    All new root/scalar arguments derive from its original resident slot.
    A successful ordinary finish call returns zero; that status must never
    become the architectural capture's frame pointer.
    """
    require(expected_finish_kind in FINISH_KINDS, 'unknown requested callback finish kind')
    new_names={'callback_finish_arguments_site','callback_finish_call_site',
        'callback_finish_call_return','callback_finish_guard_return','callback_restore_frame_site',
        'callback_saved_restore_site','callback_return_site','callback_return_end',FINISH_EXPORT}
    present=new_names&set(s)
    require(not present or present==new_names, 'partial HIA callback finish symbols')
    kind=FINISH_KINDS[1] if present else FINISH_KINDS[0]
    require(kind==expected_finish_kind, 'actual callback finish differs from explicitly requested kind')
    base=callback['normal_continuation'];code,parts,emit,rip=sequence(base)
    call=None
    if kind==FINISH_KINDS[0]:
        rip('phase13',bytes.fromhex('48 c7 05'),s['runtime_state']+16,struct.pack('<I',13))
        rip('load_result_frame',bytes.fromhex('48 8b 05'),s['captured_frame'])
        emit('read_result',bytes.fromhex('48 8b 50 70'))
        rip('publish_result',bytes.fromhex('48 89 15'),s['runtime_state']+112)
        rip('count_completed_return',bytes.fromhex('48 ff 05'),s['runtime_state']+40)
        rip('restore_returned_frame',bytes.fromhex('48 8b 05'),s['captured_frame'])
        rip('publish_returned_frame',bytes.fromhex('48 89 05'),s['runtime_state']+200)
        rip('phase11',bytes.fromhex('48 c7 05'),s['runtime_state']+16,struct.pack('<I',11))
    else:
        require(base==s['callback_finish_arguments_site'], 'callback finish does not follow bridge success')
        rip('finish_frame_root',bytes.fromhex('48 8b 3d'),s['captured_frame'])
        emit('finish_frame_length',b'\xbe'+struct.pack('<I',160))
        rip('finish_runtime_root',bytes.fromhex('48 8d 15'),s['exec_fetch_context'])
        emit('finish_runtime_length',b'\xb9'+struct.pack('<I',512))
        emit('finish_frame_scalar',bytes.fromhex('49 89 f8'))
        require(len(code)==27 and base+len(code)==s['callback_finish_call_site'] and
                s['callback_finish_call_return']==s['callback_finish_call_site']+5,
                'callback finish call boundary changed')
        call=dict(address=s['callback_finish_call_site'],return_site=s['callback_finish_call_return'],
            target=s[FINISH_EXPORT],target_name=FINISH_EXPORT)
        emit('finish_call',b'\xe8'+struct.pack('<i',call['target']-call['return_site']))
        emit('finish_refusal_guard',b'\x48\x85\xc0\x0f\x85'+
            struct.pack('<i',s['fatal_status']-(call['return_site']+9)))
        require(base+len(code)==s['callback_finish_guard_return']==s['callback_restore_frame_site'],
                'callback finish full-u64 guard boundary changed')
        rip('restore_returned_frame',bytes.fromhex('48 8b 05'),s['captured_frame'])
        require(base+len(code)==s['callback_saved_restore_site'], 'full-width callback frame reload changed')
    debt=callback['derived_before_native_call_bytes']
    emit('unalign_callback',bytes.fromhex('48 83 c4 08'),stack_change=-8);debt-=8
    for register in reversed(SAVED):
        index=stack.REG64.index(register)
        raw=(b'\x41' if index>=8 else b'')+bytes([0x58+index%8])
        emit('pop_'+register,raw,stack_change=-8);debt-=8
    require(debt==capture['callback_entry_debt'], 'callback saves do not restore original entry depth')
    if call:require(base+len(code)==s['callback_return_site'], 'callback RET label changed')
    emit('return_to_capture',b'\xc3',stack_change=-8);debt-=8
    require(debt==capture['captured_frame_bytes']==160, 'callback RET does not leave the original raw frame')
    require(base+len(code)==s['process_exit'], 'unbound normal callback bytes before terminal exit')
    if call:require(base+len(code)==s['callback_return_end'], 'callback return end changed')
    for image in images:
        require(image_binding.section_bytes(image,base,len(code))==code,
                'normal callback finish/guard/frame-restoration bytes changed')
    return dict(kind=kind,site=base,end=base+len(code),hex=code.hex(),parts=parts,call=call,
        exact_root_bytes=[160,512],scalar_frame_address=callback['raw_frame']['address'],
        frame_root_and_scalar_from_same_captured_slot=True,full_width_frame_restored_to_rax=True,
        status_is_not_architectural_frame=True,callee_saved_registers_restored=list(reversed(SAVED)),
        callback_ret_stack_bytes=debt,callback_capture_return=capture['callback_return'],
        copied_frame_bytes=0,ordinary_publications_owned_by_hia=bool(call),
        native_return_validation_required=True)


def capture_return(instructions,symbols,capture,finish):
    """Consume released post-callback guards, exact GPR pops, SWAPGS and IRETQ.

    The instruction boundary returns to the original capture object. No
    compiler-generated helper is permitted to modify RSP on this route.
    IRETQ is the explicit CPL3 handoff, not an ordinary function return.
    """
    require(finish['full_width_frame_restored_to_rax'] is True and
            finish['callback_capture_return']==capture['callback_return'],
            'native return lacks the original callback frame provenance')
    c=EntryCursor(instructions,capture['callback_return'],symbols['syscall_top']%16)
    c.debt=c.maximum=finish['callback_ret_stack_bytes']
    frame_guards(c)
    require(len(c.guards)==15 and c.debt==160 and c.maximum==168,
            'post-callback native frame guard depth changed')
    c.take('mov','rsp,rax',raw=bytes.fromhex('48 89 c4'),label='restore_original_capture_stack')
    for register in reversed(GPRS):
        index=stack.REG64.index(register)
        raw=(b'\x41' if index>=8 else b'')+bytes([0x58+index%8])
        c.take('pop',register,raw=raw,change=-8,label='restore_'+register)
    require(c.debt==40, 'native return did not leave exactly the five-word IRET frame')
    c.take('swapgs',raw=bytes.fromhex('0f 01 f8'),label='restore_user_gs')
    handoff=c.take('iretq',raw=bytes.fromhex('48 cf'),change=-40,label='architectural_user_return')
    require(c.debt==0, 'IRETQ local stack consumption changed')
    c.take('ud2',raw=bytes.fromhex('0f 0b'),label='unreachable_after_iret')
    return dict(site=capture['callback_return'],end=c.at,guards=c.guards,steps=c.steps,
        guard_count=len(c.guards),captured_frame_bytes=160,maximum_stack_bytes=c.maximum,
        restored_gprs=list(reversed(GPRS)),iret_frame_bytes=40,
        handoff_site=handoff.address,architectural_handoff='iretq',
        full_width_original_frame_provenance=True,local_stack_debt_at_handoff=0,
        user_rsp_restored_by_iret=True,ordinary_return_calls=0,
        privileged_execution_observed=False,guest_executions=0)


def bind_exit(images,s,expected_kind):
    require(expected_kind in KINDS, 'unknown requested syscall-exit proof kind')
    new_names={'exit_publish_arguments_site','exit_publish_call_site',
               'exit_publish_call_return','exit_publish_guard_return',PUBLISHER_EXPORT}
    present=new_names&set(s)
    require(not present or present==new_names, 'partial HIA exit publication symbols')
    kind=KINDS[1] if present else KINDS[0]
    require(kind==expected_kind, 'actual exit path differs from explicitly requested proof kind')
    base=s['process_exit'];code,parts,emit,rip=sequence(base)
    call=None
    if kind==KINDS[0]:
        rip('load_exit_status',bytes.fromhex('48 8b 05'),s['process_state']+8)
        rip('publish_exit_status',bytes.fromhex('48 89 05'),s['runtime_state']+216)
        rip('load_terminating_syscall',bytes.fromhex('48 8b 05'),s['process_state']+16)
        rip('publish_terminating_syscall',bytes.fromhex('48 89 05'),s['runtime_state']+224)
        rip('publish_phase16',bytes.fromhex('48 c7 05'),s['runtime_state']+16,struct.pack('<I',16))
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
    require(base+len(code)==s['process_halt'], 'terminal CLI/halt adjacency changed')
    emit('halt',b'\xf4')
    emit('repeat_halt',bytes.fromhex('eb fd'))
    require(base+len(code)==s['trap_0'], 'exit terminal has unbound bytes before trap stubs')
    for image in images:
        require(image_binding.section_bytes(image,base,len(code))==code, 'terminal exit instruction bytes changed')
    return dict(kind=kind,site=base,end=base+len(code),hex=code.hex(),parts=parts,call=call,
        status_bits=64 if call else None,ordinary_publication_only=bool(call),
        cli_retained=True,halt_retained=True,returns_to_user=False)


def bind_relevant_symbols(images,physical,expected_kind,expected_callback_kind,expected_finish_kind,
                          expected_tls_kind=TLS_KINDS[0]):
    s=physical['symbols']
    checked=image_binding.bind_symbols(images,physical,FAULT_CAPTURE_KIND)
    names={'process_exit','process_halt','process_state','frame_bridge_context','frame_bridge_context_end',
        'system_context','system_context_end','user_context','user_context_end','initial_frame',
        'user_context_request','user_context_guard_return','gs_descriptor','captured_frame',
        'gs_arguments_site','gs_call_site','gs_call_return','setup_call_site','setup_call_return',
        'timer_start_count_site','enter_call_site','bridge_arguments_site','bridge_call_site','bridge_call_return',
        'native_vfs_syscall_gs','native_syscall_setup',CAPTURE_EXPORT,BRIDGE_EXPORT}
    if expected_kind==KINDS[1]:
        names.update(('exit_publish_arguments_site','exit_publish_call_site',
                      'exit_publish_call_return','exit_publish_guard_return',PUBLISHER_EXPORT))
    if expected_callback_kind==CALLBACK_KINDS[1]:
        names.update(('callback_observe_arguments_site','callback_observe_call_site',
                      'callback_observe_call_return','callback_observe_guard_return',OBSERVER_EXPORT))
    if expected_finish_kind==FINISH_KINDS[1]:
        names.update(('callback_finish_arguments_site','callback_finish_call_site',
            'callback_finish_call_return','callback_finish_guard_return','callback_restore_frame_site',
            'callback_saved_restore_site','callback_return_site','callback_return_end',FINISH_EXPORT))
    if expected_tls_kind in TLS_KINDS[1:]:names.update(TLS_SYMBOLS)
    if expected_tls_kind==TLS_KINDS[2]:names.update(GET_SYMBOLS)
    require(names<=set(s), 'missing syscall exit symbol')
    for image in images:
        require(names<=set(image['symbols']) and
                all(image['symbols'][name]['value']==s[name] for name in names),
                'syscall exit symbol receipt differs from actual ELF')
        require(bool(PUBLISHER_EXPORT in image['symbols'])==(expected_kind==KINDS[1]),
                'legacy proof cannot hide an actual HIA publisher')
        require(bool(OBSERVER_EXPORT in image['symbols'])==(expected_callback_kind==CALLBACK_KINDS[1]),
                'legacy callback proof cannot hide an actual HIA observer')
        require(bool(FINISH_EXPORT in image['symbols'])==(expected_finish_kind==FINISH_KINDS[1]),
                'legacy callback finish proof cannot hide an actual HIA finish owner')
        require(all((name in image['symbols'])==(expected_tls_kind in TLS_KINDS[1:]) for name in TLS_SYMBOLS),
                'legacy syscall proof cannot hide TLS symbols')
        require(all((name in image['symbols'])==(expected_tls_kind==TLS_KINDS[2]) for name in GET_SYMBOLS),
                'SET-only syscall proof cannot hide GET continuation symbols')
        data_names={'process_state','frame_bridge_context','frame_bridge_context_end',
            'system_context','system_context_end','user_context','user_context_end',
            'initial_frame','user_context_request','gs_descriptor','captured_frame','tls_context','tls_context_end'}
        require(all(image['symbols'][name]['section']==image['sections']['.text']['index']
                    for name in names-data_names), 'syscall control label moved outside loaded text')
        require(image['symbols']['user_context_request']['section']==image['sections']['.rodata']['index'],
                'context request symbol is not in readonly data')
    checked.update({name:s[name] for name in sorted(names)})
    return checked


def tls_native_bounds(instructions,rows,s,debt,expected_tls_kind=TLS_KINDS[1]):
    """Use the unchanged TLS analyzer only within the exact six-object graph."""
    coordinator={'native_disk_init_tls_set_initialize','native_disk_init_tls_set',TLS_EXPORTS[1],TLS_EXPORTS[2]}
    owner={'native_disk_init_tls_'+name for name in ('initialize','begin','validate','complete','accept_user_snapshot')}
    planner={'native_disk_init_arch_prctl_plan','native_disk_init_arch_prctl_validate'}
    expected=(coordinator,owner,planner,{'native_x86_tls_snapshot'},{'native_x86_tls_set_commit'},{TLS_EXPORTS[0]})
    selected=[]
    for exports in expected:
        candidates=[row for row in rows if set(row['exports'])==exports]
        require(len(candidates)==1, 'TLS graph role lacks a unique complete native object')
        selected.append(candidates[0])
    require(expected_tls_kind in TLS_KINDS[1:] and
        len(rows)==(104 if expected_tls_kind==TLS_KINDS[2] else 103) and
        len({row['path'] for row in selected})==6,
        'TLS syscall graph is not the explicitly selected six-role inventory')
    spans=[(row['text_base'],row['text_base']+row['text_bytes']) for row in selected]
    analyzer=tls_stack.Analyzer(instructions,spans,s,-1,262144-debt)
    exports={}
    try:
        for name in TLS_EXPORTS:
            exports[name]=analyzer.function(s[name])
            require(exports[name]['return_sites']>0, 'TLS component has no ordinary return')
    except tls_stack.ProofError as error:
        raise stack.ProofError('isolated TLS graph: '+str(error)) from error
    require(not analyzer.handoff_sites, 'TLS syscall graph contains an architectural handoff')
    def role(address):
        found=[i for i,(lo,hi) in enumerate(spans) if lo<=address<hi]
        require(len(found)==1, 'TLS reachable function escapes its six original objects')
        return found[0]
    crossed=[];reached_roles=set()
    for (address,mode),function in analyzer.functions.items():
        require(mode=='native', 'TLS graph unexpectedly includes assembly mode')
        source_role=role(address);reached_roles.add(source_role)
        for call in function['calls']:
            target_role=role(call['target'])
            if target_role!=source_role:
                names=[name for name,at in selected[target_role]['exports'].items() if at==call['target']]
                require(len(names)==1, 'TLS cross-object call is not an exact declared export')
                crossed.append(dict(caller_role=source_role,provider_role=target_role,
                    target_name=names[0],address=call['address'],target=call['target']))
    expected_cross={(0,'native_x86_tls_snapshot'):1,(0,'native_x86_tls_set_commit'):1,
        (0,'native_disk_init_arch_prctl_plan'):1,(1,'native_disk_init_arch_prctl_validate'):1,
        **{(0,name):1 for name in owner}}
    require(Counter((row['caller_role'],row['target_name']) for row in crossed)==Counter(expected_cross),
            'TLS machine cross-object graph differs from its nine declared calls')
    require(reached_roles==set(range(6)), 'TLS authority/SET graph omits a declared native role')
    functions=[dict(row) for _,row in sorted(analyzer.functions.items())]
    return dict(kind=expected_tls_kind,native_regions=6,object_paths=[row['path'] for row in selected],
        exports={name:dict(export_stack_bytes=row['bytes'],with_one_call_return_bytes=row['bytes']+8,
            with_callback_debt_bytes=debt+8+row['bytes'],return_sites=row['return_sites'],critical_chain=row['chain'])
            for name,row in exports.items()},functions=functions,reachable_functions=len(functions),
        reachable_instructions=len(analyzer.decoded_reachable),cross_object_calls=crossed,
        cross_object_call_count=9,all_six_object_roles_reachable=True,
        synchronous_trap_sites=sorted(analyzer.trap_sites),analyzer=identity(Path(tls_stack.__file__)),
        exact_released_analyzer_unchanged=True,swapgs_has_zero_synchronous_stack_debt=True,
        gs_authority_requires_separate_runtime_binding=True,asynchronous_safety_qualified=False),analyzer



def _function_instruction_addresses(instructions,function):
    """Walk exact intra-function edges; CALL children are separately named."""
    pending=[function['start']];seen=set()
    while pending:
        address=pending.pop()
        if address in seen:continue
        require(address in instructions, 'shared provider has an undecoded instruction')
        seen.add(address);ins=instructions[address]
        if ins.operation in ('ret','ud2'):continue
        if ins.operation=='jmp':
            pending.append(stack.direct_target(ins));continue
        if ins.operation.startswith('j'):
            pending.append(stack.direct_target(ins))
        pending.append(ins.following)
    require(len(seen)==function['instructions'], 'shared provider CFG instruction inventory differs')
    return sorted(seen)


def _shared_get_functions(instructions,get_analyzer,other,spans,roles,label):
    allowed=[spans[index] for index in roles]
    expected={key for key in get_analyzer.functions if
        any(lo<=key[0]<hi for lo,hi in allowed)}
    shared=set(get_analyzer.functions)&set(other.functions)
    require(shared==expected and bool(shared), 'GET shared '+label+' provider closure changed')
    records=[]
    for key in sorted(shared):
        a,b=get_analyzer.functions[key],other.functions[key]
        require(key[1]=='native' and a==b, 'GET shared '+label+' function bounds or edges differ')
        addresses=_function_instruction_addresses(instructions,a)
        require(set(addresses)<=get_analyzer.decoded_reachable and
                set(addresses)<=other.decoded_reachable,
                'GET shared '+label+' decoded instruction custody differs')
        records.append(dict(address=key[0],mode=key[1],bytes=a['bytes'],return_sites=a['return_sites'],
            instructions=len(addresses),instruction_addresses_sha256=sha(b''.join(
                struct.pack('<Q',address) for address in addresses)),
            function_row_sha256=sha(json.dumps(a,sort_keys=True,separators=(',',':')).encode())))
    return records


def get_native_bounds(instructions,rows,s,debt,original_analyzer,tls_analyzer):
    """Bind the actual five-object GET closure, preserving the old graph proof."""
    expected=({GET_EXPORT},{'native_disk_init_arch_prctl_plan','native_disk_init_arch_prctl_validate'},
        {'native_disk_init_usercopy_plan'},{'native_disk_init_anon_ownership'},
        {'native_disk_init_usercopy'})
    require(len(rows)==104, 'GET graph requires the exact104 inventory')
    selected=[]
    for exports in expected:
        matches=[row for row in rows if set(row['exports'])==exports]
        require(len(matches)==1, 'GET graph role lacks a unique complete original object')
        selected.append(matches[0])
    require(len({row['path'] for row in selected})==5, 'GET provider roles alias')
    spans=[(row['text_base'],row['text_base']+row['text_bytes']) for row in selected]
    analyzer=stack.Analyzer(instructions,spans,s,-1,262144-debt)
    exported=analyzer.function(s[GET_EXPORT])
    require(exported['return_sites']>0 and not analyzer.handoff_sites,
            'GET copyout is not an ordinary-return closed graph')
    def role(address):
        found=[i for i,(lo,hi) in enumerate(spans) if lo<=address<hi]
        require(len(found)==1, 'GET call escapes its five bound original objects')
        return found[0]
    crossed=[];reached=set()
    for (address,mode),function in analyzer.functions.items():
        require(mode=='native', 'GET native graph includes assembly mode')
        source=role(address);reached.add(source)
        for call in function['calls']:
            target=role(call['target'])
            if source==target:continue
            names=[name for name,at in selected[target]['exports'].items() if at==call['target']]
            require(len(names)==1, 'GET cross-object target is not a declared export')
            crossed.append(dict(caller_role=source,provider_role=target,target_name=names[0],**call))
    wanted={(0,'native_disk_init_arch_prctl_validate'):1,(0,'native_disk_init_usercopy_plan'):1,
        (0,'native_disk_init_usercopy'):1,(2,'native_disk_init_anon_ownership'):1}
    require(Counter((row['caller_role'],row['target_name']) for row in crossed)==Counter(wanted),
            'GET graph differs from three imports plus original ownership edge')
    require(reached==set(range(5)), 'GET graph omits a declared provider')
    original_shared=_shared_get_functions(instructions,analyzer,original_analyzer,spans,[2,3,4],'original')
    tls_shared=_shared_get_functions(instructions,analyzer,tls_analyzer,spans,[1],'TLS')
    require(not set(original_analyzer.functions)&set(tls_analyzer.functions),
            'GET integration changed original/TLS disjointness')
    return dict(kind=TLS_KINDS[2],native_regions=5,
        object_roles=['caller','arch_plan','usercopy_plan','ownership','transfer'],
        object_paths=[row['path'] for row in selected],
        export=GET_EXPORT,export_stack_bytes=exported['bytes'],
        with_one_call_return_bytes=8+exported['bytes'],
        with_callback_debt_bytes=debt+8+exported['bytes'],critical_chain=exported['chain'],
        functions=[dict(row) for _,row in sorted(analyzer.functions.items())],
        reachable_functions=len(analyzer.functions),reachable_instructions=len(analyzer.decoded_reachable),
        cross_object_calls=crossed,cross_object_call_count=4,caller_direct_import_count=3,
        all_five_object_roles_reachable=True,shared_original_functions=original_shared,
        shared_tls_functions=tls_shared,
        shared_provider_functions_exactly_equal=True,original_TLS_graph_disjointness_preserved=True,
        no_new_privileged_allowlist=True,kernel_scalar_copy_provider_not_misrepresented_as_typed=True,
        ordinary_return_only=True,additional_callback_stack_saves=0),analyzer


def prove(executable,physical_binding,*,expected_exit_kind=KINDS[1],expected_callback_kind=CALLBACK_KINDS[1],
          expected_finish_kind=FINISH_KINDS[1],expected_stop_kind=stack.STOP_KINDS[0],
          expected_tls_kind=TLS_KINDS[0]):
    """Prove a verified exact image; legacy baseline mode is always explicit."""
    require(expected_exit_kind in KINDS, 'unsupported explicit exit proof kind')
    require(expected_callback_kind in CALLBACK_KINDS, 'unsupported explicit callback proof kind')
    require(expected_finish_kind in FINISH_KINDS, 'unsupported explicit callback finish proof kind')
    require(expected_tls_kind in TLS_KINDS, 'unsupported explicit TLS proof kind')
    source_before={str(path.relative_to(ROOT)):identity(path) for path in sorted(source_paths())}
    policy=load_policy();s=physical_binding['symbols']
    before_digest=sha(json.dumps(dict(executable=executable,physical=physical_binding,
        expected_exit_kind=expected_exit_kind,expected_callback_kind=expected_callback_kind,
        expected_finish_kind=expected_finish_kind,expected_stop_kind=expected_stop_kind,
        expected_tls_kind=expected_tls_kind),sort_keys=True,separators=(',',':')).encode())
    images,raw_images,rows=image_binding.bind_images(executable,s)
    symbols=bind_relevant_symbols(images,physical_binding,expected_exit_kind,expected_callback_kind,expected_finish_kind,expected_tls_kind)
    stop_binding=stack.bind_stop_envelope(images,s,expected_stop_kind)
    physical=bind_physical(images,physical_binding,expected_tls_kind)
    spans,names,bound_text=image_binding.bind_native(images,rows,s)
    bound_objects=bind_original_objects(images,rows,s)
    capture_release=bind_capture_lock(rows,policy)
    setup=bind_setup(images,s)
    critical={}
    for name in ('native_vfs_syscall_gs','native_syscall_setup',BRIDGE_EXPORT):
        selected=[row for row in bound_objects if name in row['exports']]
        require(len(selected)==1, 'required syscall provider is not uniquely bound: '+name)
        critical[name]=selected[0]
    objdump_name=shutil.which('objdump')
    require(objdump_name is not None, 'objdump is required for syscall stack proof')
    objdump=Path(objdump_name).resolve()
    decoder_before=identity(objdump);python_before=identity(Path(sys.executable).resolve())
    section=images[0]['sections']['.text']
    start=s['syscall_callback'];end=section['address']+section['size']
    instructions=stack.decode(image_binding.section_bytes(images[0],start,end-start),start,objdump)
    capture=capture_entry(instructions,s)
    callback=bind_callback(images,s,capture,instructions,expected_callback_kind,expected_tls_kind)
    finish_binding=bind_finish(images,s,capture,callback,expected_finish_kind)
    native_normal_return=capture_return(instructions,s,capture,finish_binding)
    require(native_normal_return['end']==capture_release['text_base']+capture_release['text_bytes'],
            'native architectural return does not consume the complete released capture tail')
    exit_binding=bind_exit(images,s,expected_exit_kind)
    debt=callback['derived_before_native_call_bytes']
    require(debt==policy['expected_derived_callback_debt'], 'callback debt differs from checked policy')
    analyzer=stack.Analyzer(instructions,spans,s,-1,262144-debt)
    observer=None
    if callback['observer_call'] is not None:
        observer=analyzer.function(s[OBSERVER_EXPORT])
        require(observer['return_sites']>0, 'ordinary callback observer cannot return')
    bridge=analyzer.function(s[BRIDGE_EXPORT])
    require(bridge['return_sites']>0, 'current bridge has no normal return to the terminal selector')
    finish=None
    if finish_binding['call'] is not None:
        finish=analyzer.function(s[FINISH_EXPORT])
        require(finish['return_sites']>0, 'ordinary callback finish owner cannot return')
    publisher=None
    if exit_binding['call'] is not None:
        publisher=analyzer.function(s[PUBLISHER_EXPORT])
        require(publisher['return_sites']>0, 'ordinary exit publisher cannot return')
    # A publication refusal reaches fatal_status on this same syscall stack,
    # without the hardware/stub/GPR debt of the separate IST1 fault path.
    require(image_binding.section_bytes(images[0],s['fatal_status'],1)==b'\xfa' and
            image_binding.section_bytes(images[0],s['halt_forever'],4)==bytes.fromhex('fa f4 eb fc'),
            'same-stack fail-stop envelope changed')
    fatal=analyzer.function(s['fatal_status'],'boot')
    require(fatal['return_sites']==0 and len(fatal['calls'])==1 and
            fatal['calls'][0]['address']==s['stop_report_call_site'] and
            fatal['calls'][0]['caller_debt']==16, 'same-stack stop-report envelope changed')
    stop_target=fatal['calls'][0]['target']
    require(names.get(stop_target)==stop_binding['native_export'],
            'same-stack refusal calls a different explicitly selected stop target')
    reached=set();pending=[stop_target]
    while pending:
        address=pending.pop()
        if address in reached:continue
        reached.add(address)
        pending.extend(call['target'] for call in analyzer.functions[(address,'native')]['calls'])
    require(s['native_disk_init_stop_report'] in reached, 'same-stack refusal lost the original stop reporter')
    require(not analyzer.handoff_sites, 'syscall-exit native path reaches an unmodeled stack handoff')
    tls_graph=tls_analyzer=None
    if expected_tls_kind in TLS_KINDS[1:]:
        tls_graph,tls_analyzer=tls_native_bounds(instructions,rows,s,debt,expected_tls_kind)
        require(not set(analyzer.functions)&set(tls_analyzer.functions),
                'TLS graph overlaps an original syscall native call graph')
    get_graph=get_analyzer=None
    if expected_tls_kind==TLS_KINDS[2]:
        get_graph,get_analyzer=get_native_bounds(instructions,rows,s,debt,analyzer,tls_analyzer)
    bounds=dict(capture_and_guard=capture['maximum_before_callback'],
        callback_prefix=debt,callback_observation=debt+(8+observer['bytes'] if observer else 0),
        bridge_call=debt+8+bridge['bytes'],
        callback_finish=debt+(8+finish['bytes'] if finish else 0),
        normal_native_return=native_normal_return['maximum_stack_bytes'],
        terminal_publication=debt+(8+publisher['bytes'] if publisher else 0),
        same_stack_fail_stop=debt+fatal['bytes'])
    if tls_graph:
        bounds.update({name:row['with_callback_debt_bytes'] for name,row in tls_graph['exports'].items()})
    if get_graph:bounds[GET_EXPORT]=get_graph['with_callback_debt_bytes']
    maximum=max(bounds.values())
    required=maximum*policy['minimum_capacity_multiple']+policy['additional_reserve_bytes']
    require(required<=262144, 'syscall stack lacks the unchanged transitive-bound margin')
    require(identity(objdump)==decoder_before and identity(Path(sys.executable).resolve())==python_before,
            'syscall proof decoder/interpreter changed')
    require({str(path.relative_to(ROOT)) for path in source_paths()}==set(source_before),
            'syscall checker input inventory changed')
    for relative,receipt in source_before.items():
        require(identity(ROOT/relative)==receipt, 'syscall checker/source/policy changed during proof')
    for row in bound_objects:
        require(identity(row['object']['path'])==row['object'], 'native object changed during syscall proof')
    for key,raw in zip(('linked','image'),raw_images,strict=True):
        require(Path(executable[key]['path']).read_bytes()==raw, 'syscall image changed during proof')
    require(sha(json.dumps(dict(executable=executable,physical=physical_binding,
        expected_exit_kind=expected_exit_kind,expected_callback_kind=expected_callback_kind,
        expected_finish_kind=expected_finish_kind,expected_stop_kind=expected_stop_kind,
        expected_tls_kind=expected_tls_kind),sort_keys=True,separators=(',',':')).encode())==before_digest,
        'syscall input receipt changed during proof')
    functions=[dict(row,name=names.get(address,'fatal_status' if address==s['fatal_status'] else 'function@'+hex(address)))
        for (address,mode),row in sorted(analyzer.functions.items())]
    if tls_analyzer:
        functions.extend(dict(row,name=names.get(address,'function@'+hex(address)),isolated_tls_analyzer=True)
            for (address,mode),row in sorted(tls_analyzer.functions.items()))
    if get_analyzer:
        existing=set(analyzer.functions)|set(tls_analyzer.functions)
        functions.extend(dict(row,name=names.get(address,'function@'+hex(address)),isolated_GET_analyzer=True)
            for (address,mode),row in sorted(get_analyzer.functions.items()) if (address,mode) not in existing)
    require(len({(row['start'],row['mode']) for row in functions})==len(functions),
            'shared native function counted twice')
    reachable=set(analyzer.decoded_reachable)|(set(tls_analyzer.decoded_reachable) if tls_analyzer else set())
    if get_analyzer:reachable.update(get_analyzer.decoded_reachable)
    traps=set(analyzer.trap_sites)|(set(tls_analyzer.trap_sites) if tls_analyzer else set())
    if get_analyzer:traps.update(get_analyzer.trap_sites)
    return dict(schema='heptakernel.disk-init-syscall-exit-stack-proof.v5',status='PASS',
        scope=policy['scope'],expected_exit_kind=expected_exit_kind,actual_exit_kind=exit_binding['kind'],
        expected_callback_kind=expected_callback_kind,actual_callback_kind=callback['observation_kind'],
        expected_finish_kind=expected_finish_kind,actual_finish_kind=finish_binding['kind'],
        expected_tls_kind=expected_tls_kind,actual_tls_kind=callback['tls_kind'],tls_graph=tls_graph,
        get_graph=get_graph,GET_shared_provider_deduplication_bound=get_graph is not None,
        required_fault_capture_kind=FAULT_CAPTURE_KIND,
        expected_stop_kind=expected_stop_kind,fatal_path_kind=stop_binding['kind'],stop_binding=stop_binding,
        baseline_runtime_verification_required=True,configured_stack_bytes=262144,evaluated_stack_bytes=262144,
        hardware_stack_bytes=0,initial_stack_bytes=debt,initial_stack_bytes_derived_from_actual_instructions=True,
        captured_frame_bytes=capture['captured_frame_bytes'],callback_entry_debt=capture['callback_entry_debt'],
        callback_local_bytes=callback['callback_local_bytes'],
        observer_transitive_bound_bytes=observer['bytes'] if observer else 0,
        bridge_transitive_bound_bytes=bridge['bytes'],
        finish_transitive_bound_bytes=finish['bytes'] if finish else 0,
        publisher_transitive_bound_bytes=publisher['bytes'] if publisher else 0,
        fatal_transitive_bound_bytes=fatal['bytes'],component_bounds=bounds,
        maximum_stack_bytes=maximum,required_stack_bytes=required,
        minimum_capacity_multiple=3,additional_reserve_bytes=4096,unused_stack_bytes=262144-maximum,
        syscall_stack_address=s['syscall_stack'],syscall_top_address=s['syscall_top'],
        entry=capture,callback=callback,exit_binding=exit_binding,msr_setup=setup,
        finish_binding=finish_binding,native_normal_return=native_normal_return,
        capture_release=capture_release,critical_original_providers=critical,
        physical_binding=physical,relevant_symbol_binding=symbols,
        native_regions=len(spans),complete_native_text_binding=bound_text,
        complete_raw_object_binding=bound_objects,all_original_objects_reread=True,
        complete_loaded_text_sha256=sha(section['data']),
        actual_PT_LOAD_bytes_bound=True,native_rows_equal_in_both_images=True,
        functions=functions,reachable_functions=len(functions),
        native_reachable_instructions=len(reachable),
        synchronous_trap_sites=sorted(traps),further_exception_is_precondition_violation=True,
        explicit_resolved_indirect_callbacks=1,unresolved_indirect_calls=0,recursive_calls=0,
        unknown_instructions=0,unknown_stack_mutations=0,inconsistent_stack_merges=0,
        all_reachable_native_calls_analyzed=True,return_addresses_included=True,
        unchanged_boot_and_fault_analyzer=True,old_stack_reservations_unchanged=True,
        raw_frame_root_preserves_parent_call_frame=True,
        same_stack_fail_stop_bound=True,original_stop_report_reachable=True,
        ordinary_user_return_stack_bound=True,normal_return_frame_restored=True,
        ordinary_user_return_qualified=False,irq_or_nested_entry_qualified=False,
        fred_or_shadow_stack_qualified=False,runtime_qualified=False,guest_executions=0,
        privileged_host_executions=0,changed_image_executions=0,full_linux_acceptance='HOLD',
        preconditions=policy['preconditions'],limitations=policy['limitations'],
        images={key:executable[key] for key in ('linked','image')},
        decoder=decoder_before,interpreter=python_before,source_inputs=source_before,
        checker=source_before[str(Path(__file__).resolve().relative_to(ROOT))],
        policy=source_before[str(POLICY.relative_to(ROOT))],all_inputs_reread=True)


def qualify(runtime_report,*,expected_exit_kind=KINDS[1],expected_callback_kind=CALLBACK_KINDS[1],
            expected_finish_kind=FINISH_KINDS[1],expected_stop_kind=stack.STOP_KINDS[0],
            expected_tls_kind=TLS_KINDS[0]):
    import build_disk_init_runtime as runtime
    runtime_report=Path(runtime_report).resolve();raw=runtime_report.read_bytes()
    verified=runtime.verify_runtime(runtime_report)
    result=prove(verified['executable'],verified['physical_binding'],expected_exit_kind=expected_exit_kind,
                 expected_callback_kind=expected_callback_kind,expected_finish_kind=expected_finish_kind,
                 expected_stop_kind=expected_stop_kind,expected_tls_kind=expected_tls_kind)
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
    parser.add_argument('--finish-kind',choices=FINISH_KINDS,default=FINISH_KINDS[1])
    parser.add_argument('--stop-kind',choices=stack.STOP_KINDS,default=stack.STOP_KINDS[0])
    parser.add_argument('--tls-kind',choices=TLS_KINDS,default=TLS_KINDS[0])
    args=parser.parse_args()
    result=dict(schema='heptakernel.disk-init-syscall-exit-stack-proof.v5',status='FAIL',
        runtime_qualified=False,guest_executions=0,full_linux_acceptance='HOLD')
    try:
        result=qualify(args.runtime_report,expected_exit_kind=args.exit_kind,expected_callback_kind=args.callback_kind,
            expected_finish_kind=args.finish_kind,expected_stop_kind=args.stop_kind,expected_tls_kind=args.tls_kind)
    except BaseException as error:
        result.update(status='FAIL',error=repr(error));raise
    finally:
        args.output.parent.mkdir(parents=True,exist_ok=True)
        args.output.write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    print(json.dumps({key:result[key] for key in ('status','actual_exit_kind','actual_callback_kind','actual_finish_kind','initial_stack_bytes',
        'maximum_stack_bytes','required_stack_bytes','configured_stack_bytes','guest_executions')}))


if __name__=='__main__':
    main()

