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
import check_disk_init_fault_stack as image_binding
import disk_init_callback_finish_binding as completion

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
PUBLISHER_SOURCE = ROOT / 'src/disk_init_exit_publish.hepta'
PUBLISHER_ABI = ROOT / 'compatibility/disk-init-exit-publish-abi.json'
KINDS = ('original-assembly-publication-v1', 'hia-exit-publish-v1')
CALLBACK_KINDS = ('original-assembly-observation-v1', 'hia-callback-observe-v1')
NONBLOCK_KINDS = ('original-direct-frame-v1', 'hia-nonblock-bracket-v1')
COMPLETION_KINDS = completion.KINDS
COMPLETION_EXPORT = completion.EXPORT
NONBLOCK_EXPORTS = ('native_disk_init_nonblock_begin','native_disk_init_nonblock_end')
NONBLOCK_SOURCE = ROOT / 'src/disk_init_nonblock.hepta'
NONBLOCK_ABI = ROOT / 'compatibility/disk-init-nonblock-abi.json'
GPRS = ('rax','rbx','rcx','rdx','rsi','rdi','rbp','r8','r9','r10','r11','r12','r13','r14','r15')
SAVED = ('rbx','rbp','r12','r13','r14','r15')
HIGH_ALIAS = 0xffff800000000000
SOURCE_HASHES = {
    'src/x86_native_syscall_dispatch.hepta':'1d86f69c360e01992e40c207aa85255c8190736fb65f030b6109fd5b2b962ac6',
    'src/disk_init_syscall_gs.hepta':'15de0aadb1620f36a45c3e4802af4ad2fb5d129ee936ccef39629302659d2d8f',
    'src/disk_init_syscall_setup.hepta':'a8f9e20ee37983bbad734ea7dc8ef68f37716ab48c29b4de1dcd84348d7595a9',
}


NONBLOCK_SOURCE_HASHES = {
    "src/disk_init_usercopy_frame.hepta": "d337fb70fba459929177a57875348ac942e35961797d6044142676f8bfeb285e",
    "src/disk_init_vm_frame.hepta": "58cccecc2d6810245e03d35ef57f0a0850a5cf587df2bc7e5c47a8635dccd774",
    "src/x86_vfs_frame_bridge.hepta": "3e0c611cdab56650e32be10057f87fa53d790e419a4952299675e36f8f6b5778",
    "src/x86_linux_vfs_dispatch.hepta": "0e071e8b6bd18c86141df76ac9543ce178fed96fb295acebb47f9581dc434bbc",
    "src/x86_vfs_open_packet.hepta": "a0bb1ddfcb41151281741bbc55fcc5f28f86aca632b7cfe5f650034d5d31448b",
    "src/x86_vfs_open_syscalls.hepta": "fe18eec5c5e954fa87621171308a7ff2ee3192adcbef8d0ecf1e0b24d35ec635",
    "src/x86_vfs_legacy_open.hepta": "eb451cfc06531cdf6671b5b9b437356de9c3e9f6f1f28ccbba9c1051e4e20df7",
    "src/x86_vfs_status_flags_syscalls.hepta": "a2e29f191442b21f3e7651b21f6035d21e5efdf88e5987132afc72be6deebfb5",
    "src/vfs_open_owner.hepta": "b08e354beb9efc18f2773cd34a2635829e5be9b6c5238eaf2cf8f43493f1c5b8",
    "src/vfs_open_owner_rwf.hepta": "916787e6f95146c47398235a1d14dcba490a684b0ac89d8a28693b6b6eba7f2d",
    "src/x86_vfs_lifecycle_syscalls.hepta": "f51734d4dfca90a4302460a3d6b2da5b9728b434764ebb4d3abbb9a3beb44f3a",
    "src/x86_vfs_dupfd_syscalls.hepta": "9e6e5956d768eb88c8a621f4a4f724bcef1be2a217bbe2c93480cea11078410e",
    "src/x86_vfs_replace_syscalls.hepta": "3b00a3a5ed73396bb08cf624694c08955b13259d36c8525e506c6811ee43d1b0",
    "src/x86_vfs_close_range_syscalls.hepta": "43ae3ed9f08d31b432b190155de3e27bfbf833d4b700e3f74fc493be577083cc",
    "src/vfs_exec_image.hepta": "1e70fed7eb3f7709f26a43e1a3d90e5a22d15ffd43ea0a41199dcc98faded39f"
}

def source_paths():
    return set(image_binding.source_paths()) | set(completion.source_paths()) | {
        Path(__file__).resolve(), POLICY, CAPTURE_LOCK, CAPTURE_OVERLAY,
        PUBLISHER_SOURCE, PUBLISHER_ABI, ROOT / 'tests/disk_init_exit_publish_build_support.py',
        OBSERVER_SOURCE, OBSERVER_ABI, ROOT / 'tests/disk_init_callback_observe_build_support.py',
        NONBLOCK_SOURCE, NONBLOCK_ABI, ROOT / 'tests/disk_init_nonblock_build_support.py',
        ROOT / 'tools/bootstrap_hia_syscall_capture.py',
        ROOT / 'tests/test_disk_init_syscall_exit_stack.py',
        ROOT / 'docs/native-disk-init-syscall-exit-stack.md',
        *(ROOT / path for path in SOURCE_HASHES),*(ROOT / path for path in NONBLOCK_SOURCE_HASHES)}


def load_policy():
    policy = json.loads(POLICY.read_bytes())
    require(policy['schema']=='heptakernel.disk-init-syscall-exit-stack-abi.v4', 'unknown syscall-exit stack policy')
    require(policy['scope']=="single-BSP legacy CPL3 64-bit SYSCALL through the current callback's normal completion, terminal-exit or fail-stop branch",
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
    require(policy['accepted_nonblock_kinds']==list(NONBLOCK_KINDS) and
            policy['default_expected_nonblock_kind']==NONBLOCK_KINDS[1],
            'direct bridge baseline cannot qualify the NONBLOCK interval')
    require(policy['accepted_completion_kinds']==list(COMPLETION_KINDS) and
            policy['default_expected_completion_kind']==COMPLETION_KINDS[1],
            'legacy callback completion cannot qualify the HIA completion owner')
    completion_policy=completion.load_policy()
    require(policy['completion_root_bytes']==[160,512] and
            policy['completion_machine_argument_words']==5 and
            policy['completion_source_sha256']==completion_policy['source_sha256'] and
            policy['completion_abi_sha256']==completion_policy['abi_sha256'],
            'normal completion root or reviewed source changed')
    require(policy['completion_call_peak']=='derived callback debt + 8 + measured complete finish export bound' and
            policy['completion_full_status_guard_before_unwind'] is True and
            policy['completion_captured_pointer_reload_after_success'] is True and
            policy['normal_callback_ret_bound'] is True and
            policy['post_callback_architectural_return_qualified'] is False,
            'normal callback completion return boundary changed')
    require(policy['nonblock_root_bytes']==[160,122880] and
            policy['nonblock_machine_argument_words']==[4,5] and
            policy['nonblock_bridge_status_bits']==32 and policy['nonblock_end_status_bits']==64,
            'NONBLOCK root or status-width contract changed')
    require(policy['nonblock_sidecar']==dict(offset=119040,bytes=160,initial_zero=True) and
            policy['sequential_native_call_peaks_combined_by_maximum'] is True,
            'NONBLOCK allocation or sequential stack model changed')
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
    nonblock=json.loads(NONBLOCK_ABI.read_bytes())
    require(nonblock['schema']=='heptakernel.disk-init-nonblock-abi.v1' and
            nonblock['source_sha256']==sha(NONBLOCK_SOURCE.read_bytes())==
            policy['nonblock_source_sha256'], 'reviewed NONBLOCK source changed')
    require(list(nonblock['exports'])==list(NONBLOCK_EXPORTS) and
            nonblock['exports'][NONBLOCK_EXPORTS[0]]==dict(parameters=['mutbuf','mutbuf'],result='u64',machine_argument_words=4) and
            nonblock['exports'][NONBLOCK_EXPORTS[1]]==dict(parameters=['mutbuf','mutbuf','u32'],result='u64',machine_argument_words=5) and
            nonblock['exact_root_bytes']==[160,122880], 'NONBLOCK ABI changed')
    require(nonblock['context']['sidecar']==dict(offset=119040,bytes=160) and
            nonblock['canonical_ofd']['allowed_flags']==[0,1024],
            'NONBLOCK sidecar or canonical state contract changed')
    require(nonblock['provider_sources']==NONBLOCK_SOURCE_HASHES and
            policy['nonblock_provider_source_sha256']==NONBLOCK_SOURCE_HASHES,
            'NONBLOCK preserved provider source inventory changed')
    for name,digest in NONBLOCK_SOURCE_HASHES.items():
        require(sha((ROOT/name).read_bytes())==digest, 'NONBLOCK original provider source changed: '+name)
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


def bind_physical(images,physical):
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
    return dict(syscall_stack=dict(address=s['syscall_stack'],top=s['syscall_top'],bytes=262144),
        views=views,all_resident_roots_checked=all_roots['provided_resident_roots_bound'],
        context_request_bytes=80,context_request_sha256=sha(request),
        original_context_constructor_required=True,all_four_stacks_excluded_from_views=True,
        descriptor_and_stack_mapping_requires_successful_original_admission=True)


def bind_nonblock_roots(images,physical,capture,callback):
    """Derive current roots independently; the raw frame intentionally occupies the stack."""
    if callback['nonblock_kind']==NONBLOCK_KINDS[0]:
        return None
    s=physical['symbols'];context=s['system_context'];context_end=s['system_context_end']
    top=s['syscall_top'];raw=top-capture['captured_frame_bytes']
    rsp=top-callback['derived_before_native_call_bytes']
    require(context==0x401000 and context_end==context+122880,
            'NONBLOCK context root moved')
    require(raw==top-160 and rsp==top-224 and
            s['syscall_stack']<rsp<rsp+56<raw<top and raw%16==rsp%16==0,
            'NONBLOCK raw frame overlaps callback/native stack storage')
    require(context_end<=s['syscall_stack'], 'NONBLOCK context aliases the capture stack')
    for name,size in (('boot',65536),('fault',16384),('syscall',262144),('irq',262144)):
        first,last=s[name+'_stack'],s[name+'_top']
        require(last-first==size, 'NONBLOCK changed an original stack extent')
        require(context_end<=first or last<=context, 'NONBLOCK context aliases an active stack')
        if name!='syscall':
            require(top<=first or last<=raw, 'NONBLOCK raw frame aliases another active stack')
    for image in images:
        for first,last in ((context,context_end),(raw,top)):
            owners=[row for row in image['segments'] if row['type']==1 and
                row['physical']<=first<last<=row['physical']+row['memory_bytes']]
            require(len(owners)==1 and owners[0]['flags']==6,
                    'NONBLOCK root lacks a unique non-executable writable load')
        require(image_binding.section_bytes(image,context+119040,160,section='.data')==bytes(160),
                'NONBLOCK sidecar is not initially idle and clear')
    return dict(raw=dict(address=raw,bytes=160,parent='syscall_stack'),
        context=dict(address=context,bytes=122880),callback_rsp=rsp,
        sidecar=dict(address=context+119040,offset=119040,bytes=160),
        canonical_state=dict(address=context+70112,bytes=9024),
        initial_sidecar_zero=True,root_intervals_disjoint=True,
        raw_is_owned_capture_prefix=True,raw_excludes_callee_saves_and_call_return_addresses=True,
        raw_excludes_native_allocations_below_callback_rsp=True,
        context_excludes_all_active_stacks=True,
        frozen_provider_tail_preservation_is_separate_source_and_contract_obligation=True)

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


def bind_callback(images,s,capture,instructions,expected_callback_kind,expected_nonblock_kind):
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
    require(expected_nonblock_kind in NONBLOCK_KINDS, 'unknown requested NONBLOCK interval kind')
    nonblock_names={'nonblock_begin_arguments_site','nonblock_begin_call_site',
        'nonblock_begin_call_return','nonblock_begin_guard_return','nonblock_end_arguments_site',
        'nonblock_end_call_site','nonblock_end_call_return',*NONBLOCK_EXPORTS}
    present=nonblock_names&set(s)
    require(not present or present==nonblock_names, 'partial HIA NONBLOCK interval symbols')
    nonblock_kind=NONBLOCK_KINDS[1] if present else NONBLOCK_KINDS[0]
    require(nonblock_kind==expected_nonblock_kind,
            'actual callback differs from explicitly requested NONBLOCK interval kind')
    begin_call=end_call=None
    if nonblock_kind==NONBLOCK_KINDS[1]:
        require(base+len(code)==s['nonblock_begin_arguments_site'],
                'NONBLOCK begin does not follow the original observation prefix')
        rip('nonblock_begin_frame',bytes.fromhex('48 8b 3d'),s['captured_frame'])
        emit('nonblock_begin_frame_length',b'\xbe'+struct.pack('<I',160))
        rip('nonblock_begin_context',bytes.fromhex('48 8d 15'),s['system_context'])
        emit('nonblock_begin_context_length',b'\xb9'+struct.pack('<I',122880))
        require(base+len(code)==s['nonblock_begin_call_site'] and
                s['nonblock_begin_call_site']-s['nonblock_begin_arguments_site']==24 and
                s['nonblock_begin_call_return']==s['nonblock_begin_call_site']+5,
                'NONBLOCK begin call boundary changed')
        begin_call=dict(address=s['nonblock_begin_call_site'],return_site=s['nonblock_begin_call_return'],
            target=s[NONBLOCK_EXPORTS[0]],target_name=NONBLOCK_EXPORTS[0])
        emit('nonblock_begin_call',b'\xe8'+struct.pack('<i',begin_call['target']-begin_call['return_site']))
        emit('nonblock_begin_guard',b'\x48\x85\xc0\x0f\x85'+
            struct.pack('<i',s['fatal_status']-begin_call['return_site']-9))
        require(base+len(code)==s['nonblock_begin_guard_return'],
                'NONBLOCK begin full-u64 guard boundary changed')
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
    if nonblock_kind==NONBLOCK_KINDS[1]:
        require(base+len(code)==s['nonblock_end_arguments_site']==s['bridge_call_return'],
                'NONBLOCK end is not immediately after the original bridge return')
        emit('nonblock_end_bridge_status',bytes.fromhex('41 89 c0'))
        rip('nonblock_end_frame',bytes.fromhex('48 8b 3d'),s['captured_frame'])
        emit('nonblock_end_frame_length',b'\xbe'+struct.pack('<I',160))
        rip('nonblock_end_context',bytes.fromhex('48 8d 15'),s['system_context'])
        emit('nonblock_end_context_length',b'\xb9'+struct.pack('<I',122880))
        require(base+len(code)==s['nonblock_end_call_site'] and
                s['nonblock_end_call_site']-s['nonblock_end_arguments_site']==27 and
                s['nonblock_end_call_return']==s['nonblock_end_call_site']+5,
                'NONBLOCK end call boundary changed')
        end_call=dict(address=s['nonblock_end_call_site'],return_site=s['nonblock_end_call_return'],
            target=s[NONBLOCK_EXPORTS[1]],target_name=NONBLOCK_EXPORTS[1])
        emit('nonblock_end_call',b'\xe8'+struct.pack('<i',end_call['target']-end_call['return_site']))
    for image in images:
        require(image_binding.section_bytes(image,base,len(code))==code,
                'callback frame/save/alignment/bridge transport bytes changed')
    comparison_at=s['nonblock_end_call_return'] if end_call else s['bridge_call_return']
    expected_cmp=bytes.fromhex('48 83 f8 10') if end_call else bytes.fromhex('83 f8 10')
    expected_test=bytes.fromhex('48 85 c0') if end_call else bytes.fromhex('85 c0')
    result_register='rax' if end_call else 'eax'
    comparison=instructions.get(comparison_at)
    require(comparison is not None and comparison.raw==expected_cmp and
            comparison.operation=='cmp' and compact(comparison.operands)==result_register+',0x10',
            'terminal selection differs from the explicit interval status width')
    exit_branch=instructions.get(comparison.following)
    require(exit_branch is not None and exit_branch.operation=='je' and
            stack.direct_target(exit_branch)==s['process_exit'], 'terminal branch target changed')
    check=instructions.get(exit_branch.following)
    require(check is not None and check.raw==expected_test and
            check.operation=='test' and compact(check.operands)==result_register+','+result_register, 'bridge refusal test changed')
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
        observation_kind=kind,observer_call=observer_call,
        nonblock_kind=nonblock_kind,nonblock_begin_call=begin_call,nonblock_end_call=end_call,
        bridge_status_argument_bits=32 if end_call else None,terminal_selector_bits=64 if end_call else 32,
        original_frame_returns_always_reconciled_before_selection=bool(end_call),
        observer_scalar_frame=s['syscall_top']-capture['captured_frame_bytes'],
        observer_scalar_rsp=s['syscall_top']-before_call,
        capture_entry_debt=capture['callback_entry_debt'],callback_local_bytes=derived,
        derived_before_native_call_bytes=before_call,bridge_call=s['bridge_call_site'],
        bridge_return=s['bridge_call_return'],bridge_export=BRIDGE_EXPORT,
        terminal_compare=dict(address=comparison.address,hex=comparison.raw.hex()),
        terminal_branch=dict(address=exit_branch.address,hex=exit_branch.raw.hex(),target=s['process_exit']),
        refusal_branch=dict(address=refusal.address,hex=refusal.raw.hex(),target=s['fatal_status']),
        normal_completion_entry=refusal.following,
        raw_frame=dict(address=s['syscall_top']-capture['captured_frame_bytes'],bytes=160,
            upper_exclusive=s['syscall_top'],separate_from_callback_and_native_frames=True),
        live_frame_root_is_intentionally_inside_owned_capture_prefix=True,
        callback_return_address_and_callee_saves_outside_raw_frame=True)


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


def bind_relevant_symbols(images,physical,expected_kind,expected_callback_kind,expected_nonblock_kind,expected_completion_kind):
    s=physical['symbols']
    checked=image_binding.bind_symbols(images,physical)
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
    if expected_nonblock_kind==NONBLOCK_KINDS[1]:
        names.update(('nonblock_begin_arguments_site','nonblock_begin_call_site',
            'nonblock_begin_call_return','nonblock_begin_guard_return','nonblock_end_arguments_site',
            'nonblock_end_call_site','nonblock_end_call_return',*NONBLOCK_EXPORTS))
    if expected_completion_kind==COMPLETION_KINDS[1]:
        names.update((*completion.LABELS,COMPLETION_EXPORT))
    require(names<=set(s), 'missing syscall exit symbol')
    for image in images:
        require(names<=set(image['symbols']) and
                all(image['symbols'][name]['value']==s[name] for name in names),
                'syscall exit symbol receipt differs from actual ELF')
        require(bool(PUBLISHER_EXPORT in image['symbols'])==(expected_kind==KINDS[1]),
                'legacy proof cannot hide an actual HIA publisher')
        require(bool(OBSERVER_EXPORT in image['symbols'])==(expected_callback_kind==CALLBACK_KINDS[1]),
                'legacy callback proof cannot hide an actual HIA observer')
        require(all(bool(name in image['symbols'])==(expected_nonblock_kind==NONBLOCK_KINDS[1])
                    for name in NONBLOCK_EXPORTS),
                'direct bridge proof cannot hide an actual NONBLOCK owner')
        require(bool(COMPLETION_EXPORT in image['symbols'])==(expected_completion_kind==COMPLETION_KINDS[1]),
                'legacy completion proof cannot hide an actual HIA finish owner')
        data_names={'process_state','frame_bridge_context','frame_bridge_context_end',
            'system_context','system_context_end','user_context','user_context_end',
            'initial_frame','user_context_request','gs_descriptor','captured_frame'}
        require(all(image['symbols'][name]['section']==image['sections']['.text']['index']
                    for name in names-data_names), 'syscall control label moved outside loaded text')
        require(image['symbols']['user_context_request']['section']==image['sections']['.rodata']['index'],
                'context request symbol is not in readonly data')
    checked.update({name:s[name] for name in sorted(names)})
    return checked


def prove(executable,physical_binding,*,expected_exit_kind=KINDS[1],expected_callback_kind=CALLBACK_KINDS[1],
          expected_nonblock_kind=NONBLOCK_KINDS[1],expected_completion_kind=COMPLETION_KINDS[1]):
    """Prove a verified exact image; legacy baseline mode is always explicit."""
    require(expected_exit_kind in KINDS, 'unsupported explicit exit proof kind')
    require(expected_callback_kind in CALLBACK_KINDS, 'unsupported explicit callback proof kind')
    require(expected_nonblock_kind in NONBLOCK_KINDS, 'unsupported explicit NONBLOCK proof kind')
    require(expected_completion_kind in COMPLETION_KINDS, 'unsupported explicit completion proof kind')
    source_before={str(path.relative_to(ROOT)):identity(path) for path in sorted(source_paths())}
    policy=load_policy();s=physical_binding['symbols']
    before_digest=sha(json.dumps(dict(executable=executable,physical=physical_binding,
        expected_exit_kind=expected_exit_kind,expected_callback_kind=expected_callback_kind,
        expected_nonblock_kind=expected_nonblock_kind,expected_completion_kind=expected_completion_kind),sort_keys=True,separators=(',',':')).encode())
    images,raw_images,rows=image_binding.bind_images(executable,s)
    symbols=bind_relevant_symbols(images,physical_binding,expected_exit_kind,expected_callback_kind,expected_nonblock_kind,expected_completion_kind)
    physical=bind_physical(images,physical_binding)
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
    callback=bind_callback(images,s,capture,instructions,expected_callback_kind,expected_nonblock_kind)
    nonblock_roots=bind_nonblock_roots(images,physical_binding,capture,callback)
    exit_binding=bind_exit(images,s,expected_exit_kind)
    debt=callback['derived_before_native_call_bytes']
    require(debt==policy['expected_derived_callback_debt'], 'callback debt differs from checked policy')
    completion_binding=completion.bind_transport(images,s,expected_kind=expected_completion_kind,
        callback_debt=debt,capture_return=capture['callback_return'],normal_entry=callback['normal_completion_entry'])
    completion_roots=completion.physical_views(s,[row for row in images[0]['segments'] if row['type']==1],
        physical_binding['resident_roots'])
    completion_object=None
    if completion_binding['call'] is not None:
        completion_object=completion.bind_native(images,rows,s)
    analyzer=stack.Analyzer(instructions,spans,s,-1,262144-debt)
    observer=None
    if callback['observer_call'] is not None:
        observer=analyzer.function(s[OBSERVER_EXPORT])
        require(observer['return_sites']>0, 'ordinary callback observer cannot return')
    nonblock_begin=nonblock_end=None;nonblock_object=None
    if callback['nonblock_begin_call'] is not None:
        selected=[row for row in bound_objects if any(name in row['exports'] for name in NONBLOCK_EXPORTS)]
        require(len(selected)==1 and set(selected[0]['exports'])==set(NONBLOCK_EXPORTS) and
                not selected[0]['relocations'], 'NONBLOCK entries do not share one whole closed native object')
        nonblock_object=selected[0]
        nonblock_begin=analyzer.function(s[NONBLOCK_EXPORTS[0]])
        nonblock_end=analyzer.function(s[NONBLOCK_EXPORTS[1]])
        require(nonblock_begin['return_sites']>0 and nonblock_end['return_sites']>0,
                'ordinary NONBLOCK entries cannot return')
    bridge=analyzer.function(s[BRIDGE_EXPORT])
    require(bridge['return_sites']>0, 'current bridge has no normal return to the terminal selector')
    publisher=None
    if exit_binding['call'] is not None:
        publisher=analyzer.function(s[PUBLISHER_EXPORT])
        require(publisher['return_sites']>0, 'ordinary exit publisher cannot return')
    finisher=None;completion_functions=[]
    if completion_binding['call'] is not None:
        finisher=analyzer.function(s[COMPLETION_EXPORT])
        require(finisher['return_sites']>0, 'ordinary callback finisher cannot return')
        first=completion_object['text_base'];last=first+completion_object['text_bytes']
        reached=set();pending=[s[COMPLETION_EXPORT]]
        while pending:
            address=pending.pop()
            if address in reached:continue
            require(first<=address<last, 'callback finish graph escapes its whole closed object')
            reached.add(address)
            function=analyzer.functions.get((address,'native'))
            require(function is not None, 'callback finish private function lacks an analyzed bound')
            pending.extend(call['target'] for call in function['calls'])
        completion_functions=sorted(reached)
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
    require(names.get(stop_target) in ('native_disk_init_stop_report','native_disk_init_stop_start'),
            'same-stack refusal calls an unqualified stop target')
    reached=set();pending=[stop_target]
    while pending:
        address=pending.pop()
        if address in reached:continue
        reached.add(address)
        pending.extend(call['target'] for call in analyzer.functions[(address,'native')]['calls'])
    require(s['native_disk_init_stop_report'] in reached, 'same-stack refusal lost the original stop reporter')
    require(not analyzer.handoff_sites, 'syscall-exit native path reaches an unmodeled stack handoff')
    bounds=dict(capture_and_guard=capture['maximum_before_callback'],
        callback_prefix=debt,callback_observation=debt+(8+observer['bytes'] if observer else 0),
        nonblock_begin=debt+(8+nonblock_begin['bytes'] if nonblock_begin else 0),
        bridge_call=debt+8+bridge['bytes'],
        nonblock_end=debt+(8+nonblock_end['bytes'] if nonblock_end else 0),
        terminal_publication=debt+(8+publisher['bytes'] if publisher else 0),
        normal_completion=debt+(8+finisher['bytes'] if finisher else 0),
        same_stack_fail_stop=debt+fatal['bytes'])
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
        expected_nonblock_kind=expected_nonblock_kind,expected_completion_kind=expected_completion_kind),sort_keys=True,separators=(',',':')).encode())==before_digest,
        'syscall input receipt changed during proof')
    functions=[dict(row,name=names.get(address,'fatal_status' if address==s['fatal_status'] else 'function@'+hex(address)))
        for (address,mode),row in sorted(analyzer.functions.items())]
    return dict(schema='heptakernel.disk-init-syscall-exit-stack-proof.v4',status='PASS',
        scope=policy['scope'],expected_exit_kind=expected_exit_kind,actual_exit_kind=exit_binding['kind'],
        expected_callback_kind=expected_callback_kind,actual_callback_kind=callback['observation_kind'],
        expected_nonblock_kind=expected_nonblock_kind,actual_nonblock_kind=callback['nonblock_kind'],
        expected_completion_kind=expected_completion_kind,actual_completion_kind=completion_binding['kind'],
        baseline_runtime_verification_required=True,configured_stack_bytes=262144,evaluated_stack_bytes=262144,
        hardware_stack_bytes=0,initial_stack_bytes=debt,initial_stack_bytes_derived_from_actual_instructions=True,
        captured_frame_bytes=capture['captured_frame_bytes'],callback_entry_debt=capture['callback_entry_debt'],
        callback_local_bytes=callback['callback_local_bytes'],
        observer_transitive_bound_bytes=observer['bytes'] if observer else 0,
        nonblock_begin_transitive_bound_bytes=nonblock_begin['bytes'] if nonblock_begin else 0,
        bridge_transitive_bound_bytes=bridge['bytes'],
        nonblock_end_transitive_bound_bytes=nonblock_end['bytes'] if nonblock_end else 0,
        publisher_transitive_bound_bytes=publisher['bytes'] if publisher else 0,
        completion_transitive_bound_bytes=finisher['bytes'] if finisher else 0,
        fatal_transitive_bound_bytes=fatal['bytes'],component_bounds=bounds,
        maximum_stack_bytes=maximum,required_stack_bytes=required,
        minimum_capacity_multiple=3,additional_reserve_bytes=4096,unused_stack_bytes=262144-maximum,
        syscall_stack_address=s['syscall_stack'],syscall_top_address=s['syscall_top'],
        entry=capture,callback=callback,exit_binding=exit_binding,msr_setup=setup,
        capture_release=capture_release,critical_original_providers=critical,
        physical_binding=physical,relevant_symbol_binding=symbols,
        nonblock_physical_binding=nonblock_roots,nonblock_whole_native_object=nonblock_object,
        completion_binding=completion_binding,completion_physical_binding=completion_roots,
        completion_whole_native_object=completion_object,completion_reachable_functions=completion_functions,
        sequential_native_call_peaks_combined_by_maximum=True,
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
        normal_callback_ret_bound=True,normal_callback_returned_frame_address=s['syscall_top']-160,
        normal_callback_status_is_not_architectural_return=True,
        completion_standalone_bound_reused=False,post_callback_architectural_return_qualified=False,
        ordinary_user_return_qualified=False,irq_or_nested_entry_qualified=False,
        fred_or_shadow_stack_qualified=False,runtime_qualified=False,guest_executions=0,
        privileged_host_executions=0,changed_image_executions=0,full_linux_acceptance='HOLD',
        preconditions=policy['preconditions'],limitations=policy['limitations'],
        images={key:executable[key] for key in ('linked','image')},
        decoder=decoder_before,interpreter=python_before,source_inputs=source_before,
        checker=source_before[str(Path(__file__).resolve().relative_to(ROOT))],
        policy=source_before[str(POLICY.relative_to(ROOT))],all_inputs_reread=True)


def qualify(runtime_report,*,expected_exit_kind=KINDS[1],expected_callback_kind=CALLBACK_KINDS[1],
          expected_nonblock_kind=NONBLOCK_KINDS[1],expected_completion_kind=COMPLETION_KINDS[1]):
    import build_disk_init_runtime as runtime
    runtime_report=Path(runtime_report).resolve();raw=runtime_report.read_bytes()
    verified=runtime.verify_runtime(runtime_report)
    result=prove(verified['executable'],verified['physical_binding'],expected_exit_kind=expected_exit_kind,
                 expected_callback_kind=expected_callback_kind,expected_nonblock_kind=expected_nonblock_kind,
                 expected_completion_kind=expected_completion_kind)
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
    parser.add_argument('--nonblock-kind',choices=NONBLOCK_KINDS,default=NONBLOCK_KINDS[1])
    parser.add_argument('--completion-kind',choices=COMPLETION_KINDS,default=COMPLETION_KINDS[1])
    args=parser.parse_args()
    result=dict(schema='heptakernel.disk-init-syscall-exit-stack-proof.v4',status='FAIL',
        runtime_qualified=False,guest_executions=0,full_linux_acceptance='HOLD')
    try:
        result=qualify(args.runtime_report,expected_exit_kind=args.exit_kind,expected_callback_kind=args.callback_kind,
            expected_nonblock_kind=args.nonblock_kind,expected_completion_kind=args.completion_kind)
    except BaseException as error:
        result.update(status='FAIL',error=repr(error));raise
    finally:
        args.output.parent.mkdir(parents=True,exist_ok=True)
        args.output.write_text(json.dumps(result,indent=2,sort_keys=True)+'\n')
    print(json.dumps({key:result[key] for key in ('status','actual_exit_kind','actual_callback_kind','actual_nonblock_kind','actual_completion_kind','initial_stack_bytes',
        'maximum_stack_bytes','required_stack_bytes','configured_stack_bytes','guest_executions')}))


if __name__=='__main__':
    main()
