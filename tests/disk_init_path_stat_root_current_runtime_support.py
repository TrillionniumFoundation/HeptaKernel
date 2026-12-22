#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Explicit current103 ordinary-root, metadata and owned-path guest campaigns.

The original stat workload, complete memory predictor and read-only observer are
preserved. This module owns a separate predictor namespace: only ordinary
stat/lstat resolution and the root record serializer select the new independent
specification. Existing modules and their function globals are never replaced.
"""
from __future__ import annotations
import argparse
import ast
import importlib
import inspect
import json
from pathlib import Path
import re
import secrets
import struct
import sys
import tempfile
import time
from types import ModuleType

if sys.flags.optimize or not __debug__:
    raise SystemExit('Current103 root-stat qualification requires assertions')
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'tests'), str(ROOT / 'tools')]
import disk_init_getcwd_owned_current_runtime_support as common
import disk_init_getcwd_owned_current_stat_runtime_support as retained
import test_disk_init_owned_stat_runtime as original
import disk_init_owned_stat_runtime_support as oracle
import test_x86_vfs_path_stat_root as root_reference
import disk_init_usercopy_frame_build_support as old_caller
import disk_init_path_stat_root_successor_build_support as successor
from hia_link_views_support import abi_records

support = original.support
require, same, integer = common.require, common.same, common.integer
read_json, read_receipt, file_identity = common.read_json, common.read_receipt, common.file_identity
sha, write_json, receipt = common.sha, common.write_json, common.receipt
SCHEMA = 'heptakernel.disk-init-path-stat-root-current-runtime-qualification.v1'
VIEW_SCHEMA = 'heptakernel.disk-init-path-stat-root-current-observer-view.v1'
IMAGE_SCHEMA = 'heptakernel.disk-init-path-stat-root-current-linked-image.v1'
ANCESTOR_SCHEMA = 'heptakernel.current103-path-stat-root-ancestor-binding.v1'
EXPORT = 'native_disk_init_path_stat_root_owned_frame'
ORDINARY_EXPORTS = ('native_vfs_frame_path_stat_root_bridge',
                    'native_vfs_resident_path_stat_root_bridge')
ROOT_ORACLE_SHA256 = 'f88202d510bee7986553472536682f8eaaec421f58e58d47ba87fcccf95248b9'
FALSE_CLAIMS = retained.FALSE_CLAIMS
DIRECT_PROVIDERS = retained.DIRECT_PROVIDERS
PROVIDER_SPECS, PROVIDER_IMPORTS = retained.PROVIDER_SPECS, retained.PROVIDER_IMPORTS
TOTAL_FIELDS = retained.TOTAL_FIELDS
ROOT_TOTAL_FIELDS = ('ordinary_metadata_refusals', 'ordinary_root_records',
                     'ordinary_root_record_bytes_compared')
PROFILES = {'root': ('e', 'f'), 'metadata': ('a', 'b'), 'owned-paths': ('c', 'd')}
stat_contract, provider_contract, bound_text = retained.stat_contract, retained.provider_contract, retained.bound_text

# Explicit local dependencies for the byte-identical copied memory predictor.
Memory, rw, words = oracle.Memory, oracle.rw, oracle.words
PAGE, ANON, MASK, HIGH = oracle.PAGE, oracle.ANON, oracle.MASK, oracle.HIGH
COPY, GUARD, STAT_BYTES, PATH_BYTES = support.COPY, oracle.GUARD, oracle.STAT_BYTES, oracle.PATH_BYTES
SNAPSHOT_BYTES = oracle.SNAPSHOT_BYTES
owned_path_start, owned_metadata_reference = oracle.owned_path_start, oracle.owned_metadata_reference
at_reference, path_reference = oracle.at_reference, root_reference
_PREDICTOR_DEPENDENCIES = {
    'Memory': oracle.Memory, 'rw': oracle.rw, 'words': oracle.words,
    'support': oracle.support, 'owned_path_start': oracle.owned_path_start,
    'owned_metadata_reference': oracle.owned_metadata_reference,
    'at_reference': oracle.at_reference, 'path_reference': root_reference,
}


def record_from_prediction(model, prediction):
    if model is root_reference and prediction.get('phase') == 'root':
        require(prediction['inode'] == 3 and prediction['size'] == 96,
                'Independent ordinary root identity differs')
        return root_reference.root_stat_bytes()
    if model is root_reference:
        return root_reference.old.stat_bytes(prediction['inode'], prediction['size'])
    return oracle.record_from_prediction(model, prediction)


def expected(fixture,initial,claimed):
    program=fixture['program'];memory=Memory(initial,claimed,program)
    payloads=[Path(fixture['files'][name]['payload_path']).read_bytes() for name in ('/vfs/alpha.bin','/vfs/beta.bin')]
    state=support.host.canonical(support.host.imported_model(*payloads))
    namespace,packet,arena=support.host.namespace(),bytes(224),bytes(4192)
    private_request,planner_request,retained_plan=bytes(136),bytes(64),bytes(192);rows=[]
    path_request,path_plan=bytes(64),bytes(192)
    for index,call in enumerate(program['plan']):
        memory.legacy[:PAGE]=bytes([0x31+index])*PAGE
        memory.legacy[32:40]=b'alpha\0\0\0';memory.legacy[64:72]=b'beta\0\0\0\0'
        memory.legacy[30:32]=b'//'
        number=call['nr']&0xffffffff;output=call['rdx'] if number==262 else call['rsi']
        if call['fill_count']:memory.write(output-GUARD,rw.patterned(call['fill_count'],index))
        pathname=call['rsi'] if number==262 else call['rdi']
        if call.get('path_hex'):memory.write(pathname,bytes.fromhex(call['path_hex']))
        registers=dict(support.raw.SEEDS,**{k:call[k] for k in ('rdi','rsi','rdx','r10','r8','r9')},
            rax=call['nr'],rcx=program['symbols']['user_return'],r11=0x202,rsp=support.USER_RSP)
        frame=words(*(registers[n] for n in support.raw.RAW_ORDER),program['symbols']['user_return'],0x43,0x202,support.USER_RSP,0x3b)
        saved=words(*(registers[n] for n in support.raw.SAVED_ORDER))
        before_state=state;before_plan=retained_plan;before_stage=arena[96:];before_packet=packet
        legacy_before=bytes(memory.legacy[:PAGE])
        metadata_result=planner_result=admitted=copied=None;segments=[];stat_record=None
        path_copied=None;path_segments=[];path_before=path_plan
        metadata=number in (4,6,262)
        path_owned=metadata and owned_path_start(pathname)
        owned=metadata and (path_owned or not support.COPY<=output<support.COPY+PAGE)
        if number in (9,10,11):value=memory.vm.call(call)
        elif number==39:value=1
        elif owned:
            private_request=saved+bytes(8);packet=saved+namespace
            stage=legacy_before
            reference=owned_metadata_reference(packet)
            if path_owned:
                path_request=words(int.from_bytes(b'HKUCQ001','little'),1,0,pathname,PATH_BYTES,0,0,0)
                path_copied,new_path_plan,path_segments=memory.copy_plan(0,pathname,PATH_BYTES)
                assert path_copied>=0
                path_plan=new_path_plan
                captured=memory.read(pathname,path_copied,access=False)
                stage=captured+stage[path_copied:]
                if len(captured)==PATH_BYTES or b'\0' in captured:
                    struct.pack_into('<Q',reference,32,support.COPY)
            model=at_reference
            prediction=model.expected(bytes(reference),stage,state)
            metadata_result=prediction['signed_status'];value=prediction['status'];stage=prediction['after'][1]
            assert prediction['after'][0]==bytes(reference) and prediction['after'][2]==state
            if metadata_result==0:
                admitted=STAT_BYTES;stat_record=record_from_prediction(model,prediction)
                assert stage==stat_record+legacy_before[STAT_BYTES:]
                if support.COPY<=output<support.COPY+PAGE:
                    if output+STAT_BYTES>support.COPY+PAGE:value=(-14)&MASK
                    else:memory.write(output,stage[:STAT_BYTES],access=False);value=0
                else:
                    planner_request=words(int.from_bytes(b'HKUCQ001','little'),1,1,output,STAT_BYTES,0,0,0)
                    copied,new_plan,segments=memory.copy_plan(1,output,STAT_BYTES)
                    planner_result=-14 if copied<0 else 0
                    if copied<0:value=copied&MASK;copied=None
                    else:
                        retained_plan=new_plan
                        if copied:memory.write(output,stage[:copied],access=False)
                        value=0 if copied==STAT_BYTES else (-14)&MASK
            else:
                assert stage[PATH_BYTES:]==legacy_before[PATH_BYTES:] and retained_plan==before_plan
            arena=arena[:96]+stage
            assert private_request==saved+bytes(8) and packet==saved+namespace and state==before_state
            if not support.COPY<=output<support.COPY+PAGE:assert bytes(memory.legacy[:PAGE])==legacy_before
        elif metadata:
            packet=saved+namespace;model=at_reference if number==262 else path_reference
            prediction=model.expected(packet,legacy_before,state)
            metadata_result=prediction['signed_status'];value=prediction['status']
            memory.legacy[:PAGE]=prediction['after'][1]
            assert prediction['after'][0]==packet and prediction['after'][2]==state
            if not value:stat_record=record_from_prediction(model,prediction)
        else:
            model=rw.decode_file_state(state)
            value,packet,arena,state=support.unified.model_result(model,saved+namespace,legacy_before+arena[PAGE:],state)
            memory.legacy[:PAGE]=arena[:PAGE]
        after=dict(registers,rax=value)
        returned=words(*(after[n] for n in support.raw.RAW_ORDER),support.USER_RSP,0x202,0x43,0x3b,0x3b)
        memory.write(support.DATA+support.RESULT_OFFSET+index*160,returned)
        memory.write(support.DATA+support.SCRATCH_OFFSET,returned)
        memory.write(support.STACK+3896,words(0x202))
        snapshot=memory.read(output-GUARD,call['snapshot_count'])
        memory.write(support.STACK+call['snapshot_slot']*SNAPSHOT_BYTES,snapshot)
        digest=support.page_digest(bytes(memory.legacy[:PAGE]),index)
        memory.write(support.DATA+support.HASH_OFFSET+index*8,words(digest))
        memory.write(support.DATA+support.COUNTER_OFFSET,words(index+1))
        rows.append(dict(index=index,label=call['label'],number=number,full_number=call['nr'],result=value,signed_result=support.host.signed(value),
            saved=saved,registers=returned,frame=frame[:112]+words(value)+frame[120:],snapshot=snapshot,
            snapshot_slot=call['snapshot_slot'],snapshot_address=(output-GUARD)&MASK,output_address=output,
            metadata=metadata,owned_stat=owned,metadata_result=metadata_result,planner_result=planner_result,
            admitted=admitted,copied=copied,segments=segments,copy_hash=digest,state_before=before_state,state_after=state,
            stage_before=before_stage,stage_after=arena[96:],plan_before=before_plan,plan_after=retained_plan,
            stat_record=stat_record,private_request=private_request,packet_before=before_packet,packet_after=packet,
            legacy_before=legacy_before,legacy_after=bytes(memory.legacy[:PAGE])))
        rows[-1].update(path_owned=path_owned,path_address=pathname,path_copied=path_copied,
            path_segments=path_segments,path_request=path_request,path_plan_before=path_before,path_plan_after=path_plan)
    memory.write(support.DATA+support.DONE_OFFSET,words(program['token']))
    assert not any(memory.vm.frames) and memory.vm.metadata()==claimed['metadata']
    last=rows[-1];context=namespace+packet+arena+state+last['saved']+words(1,last['result'])+bytes(32)
    by_label={r['label']:r for r in rows}
    for row in rows:
        if row['metadata']:assert row['state_before']==row['state_after']
        if row['metadata'] and row['result']==0:
            assert row['snapshot'][GUARD:GUARD+STAT_BYTES]==row['stat_record']
        if row['owned_stat']:
            assert row['private_request']==row['saved']+bytes(8)
            assert row['packet_after']==row['saved']+namespace
            if not support.COPY<=row['output_address']<support.COPY+PAGE:assert row['legacy_before']==row['legacy_after']
            assert row['stage_after'][STAT_BYTES:]==row['legacy_before'][STAT_BYTES:]
    if program['variant']=='a':
        for label in ('stat-noncontiguous','lstat-noncontiguous-beta','new-null-fd-all-flags'):
            segments=by_label[label]['segments'];assert len(segments)==2 and segments[1][1]!=segments[0][1]+PAGE
        partial=by_label['stat-partial-before-readonly']
        assert partial['copied']==23 and partial['signed_result']==-14
        assert struct.unpack_from('<Q',partial['stat_record'],48)[0]==133
        assert struct.unpack_from('<Q',partial['snapshot'],GUARD+48)[0]==81
        for label in ('cursor-after-partial-stat','cursor-after-all-stats'):assert by_label[label]['result']==37
        for label,value in (('stat-missing-before-output',-2),('new-flags-before-null-and-output',-22),
                           ('new-bad-empty-fd-before-flags',-9),('new-relative-regular-dirfd',-20),
                           ('lstat-none-first-byte',-14),('final-missing-retains-plan',-2)):
            assert by_label[label]['signed_result']==value,label
    elif program['variant']=='b':
        for label,prefix in (('new-stack-prefix-before-hole',31),('stat-initial-envelope-prefix',17),
                             ('new-empty-fd-prefix-before-hole',7)):
            assert by_label[label]['copied']==prefix and by_label[label]['signed_result']==-14
        refusal=by_label['stat-readonly-retains-beta']
        assert refusal['copied']==0 and refusal['signed_result']==-14
        assert struct.unpack_from('<Q',refusal['snapshot'],GUARD+8)[0]==2
        assert struct.unpack_from('<Q',refusal['stat_record'],8)[0]==1
        for label,value in (('new-invalid-flags-before-output',-22),('new-empty-at-fdcwd',0),
            ('new-empty-negative-fd',-9),('new-relative-invalid-fd',-9),('new-full-width-path',-14),
            ('stat-long-path',-36),('lstat-path-page-edge',-14),('new-owned-path-missing-name',-2),
            ('lstat-null-path',-14),('stat-double-leading-slash',0),('closed-empty-fd-retains-plan',-9)):
            assert by_label[label]['signed_result']==value,label
    else:
        for call,row in zip(program['plan'],rows,strict=True):
            if 'expected_errno' in call:assert row['signed_result']==call['expected_errno'],(row['label'],row['signed_result'])
    return dict(rows=rows,memory=memory,vm=memory.vm,state=state,context=context,
        private_request=private_request,planner_request=planner_request,plan=retained_plan,
        path_request=path_request,path_plan=path_plan,anonymous=memory.vm.official())

def root_plan(variant):
    rows=[];slot=0
    def meta(label,nr,name,*,path=None,out=None,expect=0,inode=None,flags=0,high=False,snapshot=192):
        nonlocal slot
        nr=(HIGH if high else 0)|nr
        p=COPY+256 if path is None else path
        dest=COPY+768 if out is None else out
        assert name is None or len(name)<=64
        # Every stimulus stays in the ordinary-output dispatch range, including its one-byte-too-late refusal.
        assert COPY<=dest<COPY+PAGE and not oracle.owned_path_start(p)
        fill=snapshot
        assert not snapshot or COPY<=dest-GUARD and dest-GUARD+snapshot<=COPY+PAGE
        row=dict(label=label,nr=nr,rdi=p,rsi=dest,rdx=0x1728394a5b6c7d8e,r10=MASK,
            r8=0xa1b2c3d4e5f60718,r9=0xfedcba9876543210,
            action=fill|(snapshot<<16)|((slot if snapshot else 0)<<24),
            fill_count=fill,snapshot_count=snapshot,snapshot_slot=slot if snapshot else 0,
            guard_bytes=GUARD,path_hex='' if name is None else name.hex(),expected_errno=expect)
        if nr&0xffffffff==262:row.update(rdi=MASK-99,rsi=p,rdx=dest,r10=flags)
        if inode is not None:row['expected_inode']=inode
        rows.append(row)
        if snapshot:slot+=1
    if variant=='e':
        meta('ordinary-stat-slash-root',4,b'/\0',inode=3)
        meta('ordinary-lstat-triple-slash-root',6,b'///\0',inode=3)
        meta('ordinary-high-stat-double-slash-root',4,b'//\0',high=True,inode=3)
        meta('ordinary-high-lstat-63-slash-root',6,b'/'*63+b'\0',high=True,inode=3)
        meta('ordinary-stat-double-leading-alpha',4,b'//alpha\0',inode=1)
        meta('ordinary-lstat-four-leading-beta',6,b'////beta\0',inode=2)
        meta('ordinary-stat-root-exact-overlap',4,b'////\0',out=COPY+256,inode=3)
        meta('ordinary-lstat-root-output-after-path',6,b'////\0',out=COPY+257,inode=3)
        meta('ordinary-stat-root-output-before-path',4,b'////\0',out=COPY+255,inode=3)
        meta('ordinary-stat-root-last-record',4,b'/\0',out=COPY+PAGE-144,inode=3,snapshot=160)
        meta('ordinary-newfstatat-root-regression',262,b'///\0',inode=3)
        meta('ordinary-newfstatat-double-alpha-regression',262,b'//alpha\0',inode=1,flags=0x100)
        meta('ordinary-stat-relative-beta-regression',4,b'beta\0',inode=2)
    elif variant=='f':
        meta('ordinary-stat-64-slashes-no-nul',4,b'/'*64,expect=-36)
        meta('ordinary-lstat-empty-path',6,b'\0',expect=-2)
        meta('ordinary-stat-double-missing',4,b'//missing\0',expect=-2)
        meta('ordinary-lstat-trailing-slash',6,b'alpha/\0',expect=-95)
        meta('ordinary-stat-slash-dot',4,b'//.\0',expect=-95)
        meta('ordinary-lstat-parent',6,b'..\0',expect=-95)
        meta('ordinary-stat-null-path',4,None,path=0,expect=-14)
        meta('ordinary-lstat-full-width-invalid-path',6,None,path=HIGH|(COPY+256),expect=-14)
        meta('ordinary-stat-root-output-one-byte-late',4,b'/\0',out=COPY+PAGE-143,expect=-14,snapshot=0)
        meta('ordinary-lstat-slash-at-page-edge',6,b'/',path=COPY+PAGE-1,expect=-14)
        meta('ordinary-stat-64-slashes-at-page-end',4,b'/'*64,path=COPY+PAGE-64,expect=-36)
        meta('ordinary-lstat-empty-at-page-edge',6,b'\0',path=COPY+PAGE-1,expect=-2)
        meta('ordinary-stat-missing-precedes-invalid-output',4,b'//missing\0',out=COPY+PAGE-143,expect=-2,snapshot=0)
        meta('ordinary-lstat-63-slashes-and-nul-at-page-end',6,b'/'*63+b'\0',path=COPY+PAGE-64,inode=3)
        meta('ordinary-stat-max-length-leading-alpha',4,b'/'*58+b'alpha\0',inode=1)
        meta('ordinary-lstat-overlong-leading-alpha',6,b'/'*59+b'alpha',expect=-36)
        meta('ordinary-newfstatat-bad-flags-root-regression',262,b'/\0',flags=1,expect=-22)
        meta('ordinary-newfstatat-root-last-record-regression',262,b'/\0',out=COPY+PAGE-144,inode=3,snapshot=160)
    else:raise ValueError(variant)
    rows.append(dict(label='last-full-width-identity',nr=HIGH|39,rdi=0,rsi=0,rdx=0,r10=0,r8=0,r9=0,
        action=0,fill_count=0,snapshot_count=0,snapshot_slot=0,guard_bytes=GUARD,path_hex='',expected_errno=1))
    assert len(rows)<=42 and support.RESULT_OFFSET+len(rows)*160<8192
    assert slot*192<oracle.STACK_BUFFER-support.STACK-GUARD
    return rows


def plan(variant):
    require(type(variant) is str and variant in ('a', 'b', 'c', 'd', 'e', 'f'),
            'Unknown current103 stat workload')
    return root_plan(variant) if variant in ('e', 'f') else oracle.plan(variant)


def profile_variants(profile):
    require(type(profile) is str and profile in PROFILES, 'Unknown current103 stat profile')
    return PROFILES[profile]


def case_matrix(profile='root'):
    return [dict(name=board + '-' + variant, board=board, variant=variant, kind='positive',
                 ram_mib=64 if variant in ('a', 'c', 'e') else 32,
                 block_size=1024 if variant in ('a', 'c', 'e') else 4096,
                 module_bytes=0 if variant in ('a', 'c', 'e') else 1024)
            for board in ('pc', 'q35') for variant in profile_variants(profile)]


def program_plan(variant):
    rows = [dict(row) for row in plan(variant)]; names = []
    for row in rows:
        value = bytes.fromhex(row.get('path_hex', ''))
        if value:
            require(len(value) <= oracle.PATH_BYTES, 'Pathname stimulus exceeds its slot')
            if value not in names:
                names.append(value)
            row['action'] |= len(value) << 40 | names.index(value) << 48
    return rows, b''.join(name.ljust(oracle.PATH_BYTES, b'\0') for name in names)


def user_program(output, frozen, variant):
    if variant in ('a', 'b', 'c', 'd'):
        return oracle.user_program(output, frozen, variant)
    return oracle.user_program(output, frozen, variant, rows=root_plan(variant))


def oracle_for_variant(variant):
    plan(variant)
    return sys.modules[__name__] if variant in ('e', 'f') else oracle


def oracle_binding():
    base = retained.oracle_binding()
    root_path = ROOT / 'tests/test_x86_vfs_path_stat_root.py'
    root_identity = file_identity(root_path)
    require(root_identity['sha256'] == ROOT_ORACLE_SHA256,
            'Independent ordinary-root component oracle differs')
    same(ast.dump(ast.parse(inspect.getsource(expected)), include_attributes=False),
         ast.dump(ast.parse(inspect.getsource(oracle.expected)), include_attributes=False),
         'Complete original memory predictor statements differ')
    require(expected.__globals__ is globals() and oracle.expected.__globals__ is vars(oracle),
            'Memory predictor namespace ownership differs')
    for name, value in _PREDICTOR_DEPENDENCIES.items():
        require(expected.__globals__[name] is value, 'Memory predictor dependency differs: ' + name)
    require(oracle.path_reference is root_reference.old and
            oracle.path_reference is not root_reference,
            'The original path oracle was replaced')
    for name in ('expected', 'root_stat_bytes'):
        require(getattr(root_reference, name).__globals__ is vars(root_reference),
                'Root component specification namespace differs')
    require(root_reference.root_stat_bytes() == at_reference.cwd_stat_bytes(),
            'Independent root directory record specifications disagree')
    return dict(original=base, root_specification=root_identity,
        memory_predictor_statements_identical=True, original_globals_mutated=False,
        selected_ordinary_model='test_x86_vfs_path_stat_root.expected',
        unchanged_owned_model='test_x86_vfs_newfstatat.expected',
        root_record_serializer='test_x86_vfs_path_stat_root.root_stat_bytes',
        original_program_generator='disk_init_owned_stat_runtime_support.user_program',
        program_row_injection_existing_interface=True, owned_getcwd_syscalls=0)


def _owners():
    return (importlib.import_module('disk_init_path_stat_root_current_support'),
            importlib.import_module('check_disk_init_path_stat_root_current_transport'))


def _predictions(machine, symbols, fixture):
    return original.predictions(machine, symbols, fixture,
                                memory_oracle=oracle_for_variant(fixture['program']['variant']))


def _observe(output, built, fixture, machine, module=None):
    root_profile = fixture['program']['variant'] in ('e', 'f')
    observed = original.observe(output, built, fixture, machine, module,
        memory_oracle=oracle_for_variant(fixture['program']['variant']),
        qualify_metadata=not root_profile)
    if root_profile:
        rows = read_json((Path(output) / 'expected-calls.json').read_bytes())
        record = root_reference.root_stat_bytes().hex()
        roots = [row for row in rows if row['metadata_result'] == 0 and row['stat_record_hex'] == record]
        require(all(not row['owned_stat'] and not row['path_owned'] for row in rows),
                'Root profile entered an owned pathname or output route')
        observed.update(ordinary_root_metadata_qualified=True,
            ordinary_metadata_refusals=sum(row['number'] in (4, 6, 262) and row['result'] < 0 for row in rows),
            ordinary_root_records=len(roots), ordinary_root_record_bytes_compared=144 * len(roots),
            file_cursor_checked_via_seek_returns=False,
            stat_abi_from_independent_specification=True,
            full_stat_required_for_zero_return=True,
            only_selected_legacy_output_record_changes=True)
        write_json(Path(output) / 'observations.json', observed)
    return observed


def _run_case(output, case, args, built, frozen):
    if case['variant'] in ('a', 'b', 'c', 'd'):
        return original.run_case(output, case, args, built, frozen)
    output.mkdir()
    report = dict(case=case, status='FAIL', runtime_image=built['executable']['image'])
    def save():
        write_json(output / 'report.json', report)
    try:
        program = user_program(output / 'program', frozen, case['variant'])
        fixture = support.make_disk(output / 'disk', program, case['block_size'], frozen)
        before = Path(fixture['image']).read_bytes(); module = None
        if case['module_bytes']:
            module = output / 'module.bin'; module.write_bytes(secrets.token_bytes(case['module_bytes']))
        require(program['created_monotonic_ns'] > frozen, 'Root program predates the source freeze')
        report.update(program=program, fixture=fixture, module=support.identity(module) if module else None,
            disk_before_sha256=sha(before), program_created_after_runtime_and_observer_freeze=True)
        save()
        machine = support.run_machine(output, case['board'], case['ram_mib'], args.qemu, built,
            fixture, module=module, timeout=300,
            frame_dumper=original.frame_dumper(fixture, memory_oracle=oracle_for_variant(case['variant'])))
        report['machine'] = machine; save()
        observed = _observe(output, built, fixture, machine, module)
        after = Path(fixture['image']).read_bytes()
        require(after == before, 'Root backing disk changed')
        raw = Path(program['path']).read_bytes()
        require(len(raw) == program['bytes'] and sha(raw) == program['sha256'], 'Root program changed')
        for name in ('source', 'object', 'linked', 'syscall_plan', 'pathname_inputs'):
            same(support.identity(program[name]['path']), program[name], 'Root program input differs')
        if module is not None:
            same(support.identity(module), report['module'], 'Root boot module changed')
        report.update(status='PASS', observations=observed, disk_unchanged=True,
            disk_after_sha256=sha(after), backing_disk_bytes_compared=len(before),
            external_qmp_quit=True, guest_memory_or_register_mutation=False)
    except BaseException as error:
        report['error'] = repr(error); raise
    finally:
        save()
    return report


def observer_view(image, proof_report):
    """Construct only the physical/executable view consumed by the old oracle."""
    require(image.get('schema') == IMAGE_SCHEMA and image.get('status') == 'LINKED',
            'Expected the explicit current linked-image report')
    require(proof_report.get('schema') == _owners()[1].SCHEMA and proof_report.get('status') == 'PASS',
            'Expected the explicit current transport report')
    for key, value in (('linked_object_count', 103), ('preserved_object_count', 101),
                       ('appended_object_count', 2)):
        integer(image.get(key), value, key)
    require(proof_report.get('complete_current_image_verified') is True and
            proof_report.get('all_sources_and_inputs_reread') is True,
            'Complete current/transport prerequisites are missing')
    proof = proof_report['proof']
    for key, value in (('original_transport_bindings', 29), ('retained_original_functions', 26),
                       ('derived_functions', 3), ('observer_calls', 25)):
        integer(proof.get(key), value, key)
    require(proof.get('all_four_stack_proofs_recomputed') is True and
            proof.get('original_101_object_gate_required') is True and
            proof.get('complete_current_image_verification_required') is True and
            proof.get('original_globals_mutated') is False, 'Transport proof scope differs')
    physical = proof['physical_binding']
    same(physical, image['static_proofs']['physical_binding'], 'Current physical proof differs')
    symbols = physical['symbols']
    required = {
        '__kernel_start', '__kernel_end', 'system_context', 'system_context_end',
        'frame_bridge_context', 'frame_bridge_context_end', 'bridge_context',
        'bridge_context_end', 'saved', 'adapter_request', 'process_state',
        'user_first', 'user_second', 'user_context', 'user_context_end',
        'initial_frame', 'descriptor_state', 'descriptor_state_reserved', 'idt',
        'startup', 'startup_end', 'load_reply', 'stack_request', 'stack_receipt',
        'boot_stack', 'boot_top', 'syscall_stack', 'syscall_top', EXPORT,
    }
    require(required <= set(symbols) and
            all(type(symbols[name]) is int and symbols[name] >= 0 for name in required),
            'Current observer symbols are incomplete or invalid')
    relations = (
        ('system_context_end', 'system_context', 122880),
        ('frame_bridge_context', 'system_context', 65600),
        ('bridge_context', 'frame_bridge_context', 0),
        ('bridge_context_end', 'bridge_context', 13536),
        ('saved', 'bridge_context_end', 0),
        ('adapter_request', 'saved', 128),
        ('process_state', 'adapter_request', 16),
        ('frame_bridge_context_end', 'process_state', 32),
        ('frame_bridge_context_end', 'frame_bridge_context', 13712),
        ('user_second', 'user_first', 4096),
        ('initial_frame', 'user_context', 32),
        ('user_context_end', 'user_context', 192),
        ('descriptor_state', 'idt', 4200),
        ('descriptor_state_reserved', 'user_context', 1200),
        ('load_reply', 'startup', 0),
        ('stack_request', 'startup', 32),
        ('stack_receipt', 'startup', 72),
        ('startup_end', 'startup', 88),
        ('boot_top', 'boot_stack', 65536),
        ('syscall_top', 'syscall_stack', 262144),
    )
    for left, right, delta in relations:
        require(symbols[left] - symbols[right] == delta,
                'Current observer layout differs: ' + left)
    require(symbols['descriptor_state'] + 16 <= symbols['startup'],
            'Descriptor observation overlaps the late aggregate')
    bindings = proof['bindings']
    calls = bindings['native_call_binding']
    require(len(calls) == 25 and calls['bridge']['target_symbol'] == EXPORT and
            calls['bridge']['target'] == symbols[EXPORT] and
            bindings['native_callback_observe_binding']['next_native_export'] == EXPORT and
            bindings['native_anonymous_binding']['frame_export'] == EXPORT,
            'The actual active bridge is not the current103 caller')
    for name in ('boot_stack', 'syscall_stack'):
        same(proof[name], image['static_proofs'][name], 'Current stack proof differs: ' + name)
    images = image['executable_binding']['images']
    require(len(images) == 2 and all(len(row['native']) == 103 for row in images),
            'Both final images must retain the complete103 object binding')
    return dict(schema=VIEW_SCHEMA, native_object_count=103, retained_object_count=101,
        active_bridge=EXPORT, executable={name: image[name] for name in
            ('linked', 'image', 'executable_binding')},
        physical_binding=physical, layout_relations=[list(row) for row in relations],
        transport_proof=proof, legacy_runtime_report=False)


def ancestor_binding(image):
    """Bind the retained metadata providers and both new complete executable objects."""
    original_receipt = image['inputs']['original']
    ancestor = read_json(read_receipt(original_receipt))
    require(ancestor.get('schema') == retained.current.current.SCHEMA and ancestor.get('status') == 'COMPILED',
            'Expected the real retained101 native ancestor')
    integer(ancestor['linked_object_count'], 101, 'retained native objects')
    integer(ancestor['preserved_vm_runtime_native']['linked_object_count'], 64, 'retained VM objects')
    paths, hashes = image['inventory']['object_paths'], image['inventory']['object_sha256']
    require(len(paths) == len(hashes) == len(set(paths)) == 103, 'Successor native inventory differs')
    same(paths[:101], ancestor['object_paths'], 'Retained stat ancestor object order differs')
    same(hashes[:101], ancestor['object_sha256'], 'Retained stat ancestor object bytes differ')
    old = ancestor['usercopy_frame']['native']
    require(old['path'] == paths[75] and old['object_sha256'] == hashes[75],
            'Retained owned-stat caller is outside its original slot')
    contracts = successor.author.check()
    native_contracts = {}
    for kind, slot in (('ordinary', 101), ('owned', 102)):
        raw = Path(paths[slot]).read_bytes()
        require(sha(raw) == hashes[slot], 'Successor object changed: ' + kind)
        native_contracts[kind] = successor.inspect_path(kind, Path(paths[slot]), contracts[kind])
        require(Path(paths[slot]).read_bytes() == raw, 'Successor object changed during inspection')
    owned_records = native_contracts['owned']['records']
    ordinary_records = native_contracts['ordinary']['records']
    require({row['name'] for row in ordinary_records if row['kind'] == 2} == set(ORDINARY_EXPORTS),
            'Ordinary successor exports differ')
    require({row['name'] for row in owned_records if row['kind'] == 2} == {EXPORT},
            'Active successor export differs')
    caller_contracts = {}
    for label, slot in (('retained', 75), ('active', 102)):
        raw = Path(paths[slot]).read_bytes()
        require(sha(raw) == hashes[slot], 'Owned-stat caller object changed')
        if label == 'retained':
            contract = retained.userviews_contract.inspect_object(raw,
                imports=old_caller.IMPORTS, exports=old_caller.EXPORTS)
            same(contract, old['contract'], 'Retained caller contract differs')
        else:
            contract = native_contracts['owned']
        caller_contracts[label] = {name: stat_contract(contract['records'], name, 1, 4, 1)
                                  for name in DIRECT_PROVIDERS}
    preserved = image['executable_binding']['preserved_101_binding']
    integer(preserved['total_native_object_count'], 101, 'retained linked-image gate')
    saved_images = image['executable_binding']['images']
    require(len(saved_images) == 2 and all(len(row['native']) == 103 for row in saved_images),
            'Both complete successor images are required')
    provider_indices, provider_contracts = {}, {}
    first = saved_images[0]['native']
    for name in PROVIDER_SPECS:
        selected = [(index, row) for index, row in enumerate(first[:101]) if name in row['exports']]
        require(len(selected) == 1, 'Expected one retained metadata provider: ' + name)
        slot, row = selected[0]
        require(row['path'] == paths[slot] and row['object_sha256'] == hashes[slot],
                'Metadata provider is outside the retained inventory')
        raw = Path(paths[slot]).read_bytes()
        require(sha(raw) == hashes[slot], 'Metadata provider object changed')
        provider_contracts[name] = provider_contract(abi_records(Path(paths[slot])), name)
        require(Path(paths[slot]).read_bytes() == raw, 'Provider changed during ABI inspection')
        provider_indices[name] = slot
    require(len(set(provider_indices.values())) == 2 and
            not {75, 101, 102} & set(provider_indices.values()), 'Provider inventory is ambiguous')
    images = []
    for image_name, saved in zip(('linked', 'image'), saved_images, strict=True):
        final = retained.current.current.image_elf(read_receipt(image[image_name]))
        integer(saved['bits'], 64 if image_name == 'linked' else 32, 'successor image bits')
        require(final['bits'] == saved['bits'], 'Successor image bits differ')
        callers = {label: bound_text(paths[slot], hashes[slot], final, saved['native'][slot])
                   for label, slot in (('retained', 75), ('ordinary', 101), ('active', 102))}
        providers = {name: bound_text(paths[slot], hashes[slot], final, saved['native'][slot])
                     for name, slot in provider_indices.items()}
        for name in DIRECT_PROVIDERS:
            target = final['symbols'][name]['value']
            for label in ('retained', 'active'):
                calls = [r for r in callers[label]['relocations'] if r['target'] == name]
                require(len(calls) == 1 and calls[0]['address'] == target,
                        'Owned caller metadata provider binding differs')
        ordinary_calls = [r for r in callers['active']['relocations'] if r['target'] == ORDINARY_EXPORTS[0]]
        require(len(ordinary_calls) == 1 and
                ordinary_calls[0]['address'] == callers['ordinary']['exports'][ORDINARY_EXPORTS[0]],
                'Active fallback does not call the complete new ordinary frame')
        retained_vm = [r for r in callers['active']['relocations'] if r['target'] == 'native_disk_init_vm_frame']
        require(len(retained_vm) == 1 and
                retained_vm[0]['address'] == final['symbols']['native_disk_init_vm_frame']['value'],
                'The original privileged VM import was replaced')
        for name, bound in providers.items():
            require(bound['exports'][name] == final['symbols'][name]['value'] and
                    len(bound['relocations']) == len(PROVIDER_IMPORTS[name]),
                    'Metadata provider dependency closure differs')
        images.append(dict(image=image[image_name], bits=final['bits'], callers=callers, providers=providers))
    same(images[0]['callers'], images[1]['callers'], 'ELF32 complete caller bindings differ')
    same(images[0]['providers'], images[1]['providers'], 'ELF32 metadata provider bindings differ')
    return dict(schema=ANCESTOR_SCHEMA, original_native_report=original_receipt,
        original_native_objects=101, original_vm_objects=64, active_native_objects=103,
        caller_contracts=caller_contracts, successor_contracts=native_contracts,
        provider_contracts=provider_contracts, provider_indices=provider_indices, images=images,
        complete_provider_closure=list(PROVIDER_SPECS),
        both_callers_bound_to_same_retained_providers=True,
        ordinary_fallback_complete_text_and_call_bound=True,
        privileged_vm_import_preserved=True, complete_object_bytes_reread=True,
        original_101_gate_required=True, legacy_runtime_report_created=False)


def prerequisites(image_path, transport_path):
    current, transport = _owners()
    binding = oracle_binding()
    image_path = Path(image_path).resolve(); raw = image_path.read_bytes(); image = read_json(raw)
    require(image.get('schema') == IMAGE_SCHEMA and image.get('status') == 'LINKED',
            'Expected the explicit current103 linked-image prerequisite')
    image_receipt = receipt(image_path, raw)
    proof, proof_receipt = transport.verify(Path(transport_path).resolve())
    same(proof['image_report'], image_receipt, 'Transport belongs to another successor image')
    require(image_path.read_bytes() == raw, 'Successor image changed during preflight')
    view = observer_view(image, proof)
    return dict(image=image, proof=proof, image_report=image_receipt,
        transport_report=proof_receipt, view=view, stat_oracle_binding=binding,
        stat_ancestor_binding=ancestor_binding(image))


def source_records(image, proof):
    current, transport = _owners()
    rows = transport.sources(image)
    for name, row in proof['source_inputs'].items():
        require(name in rows, 'Transport source is outside its complete source closure')
        same(rows[name], row, 'Transport source identity differs')
    paths = {Path(__file__).resolve(),
             ROOT / 'tests/test_disk_init_path_stat_root_current_runtime.py',
             ROOT / 'tests/test_disk_init_path_stat_root_current_runtime_support.py',
             support.disk.USER_PROGRAM_TEMPLATE}
    modules, seen = [common, retained, original, oracle, root_reference, old_caller,
                     successor, current, transport], set()
    while modules:
        module = modules.pop()
        if id(module) in seen:
            continue
        seen.add(id(module)); name = getattr(module, '__file__', None)
        if name is None:
            continue
        path = Path(name).resolve()
        if not path.is_relative_to(ROOT) or not path.is_file():
            continue
        paths.add(path)
        modules.extend(value for value in vars(module).values() if isinstance(value, ModuleType))
    for path in sorted(paths):
        require(path.is_relative_to(ROOT) and not path.is_symlink(), 'Source is outside the repository')
        name = str(path.relative_to(ROOT)); row = file_identity(path)
        if name in rows:
            same(rows[name], row, 'Successor source identity collision')
        rows[name] = row
    return dict(sorted(rows.items()))


def capture_inputs(output, inputs):
    root = Path(output) / 'inputs'; root.mkdir()
    records = source_records(inputs['image'], inputs['proof'])
    for name, row in records.items():
        path = root / 'source' / name; path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(read_receipt(row))
    for name in ('image', 'transport'):
        (root / (name + '-report.json')).write_bytes(read_receipt(inputs[name + '_report']))
    return records

def check_inputs(report, *, full=False):
    image_raw = read_receipt(report['image_report']); proof_raw = read_receipt(report['transport_report'])
    image, proof = read_json(image_raw), read_json(proof_raw)
    same(proof['image_report'], report['image_report'], 'Saved stat transport/image ancestry differs')
    same(observer_view(image, proof), report['observer_view'], 'Saved stat observer view differs')
    same(oracle_binding(), report['stat_oracle_binding'], 'Original stat oracle differs')
    same(ancestor_binding(image), report['stat_ancestor_binding'], 'Current stat ancestor binding differs')
    rows = source_records(image, proof)
    same(rows, report['source_inputs'], 'Complete stat source inventory differs')
    root = Path(report['output']) / 'inputs'
    expected = {'image-report.json', 'transport-report.json'} | {'source/' + n for n in rows}
    found = set()
    for path in root.rglob('*'):
        require(not path.is_symlink(), 'Stat input snapshot contains a symlink')
        if path.is_file():
            found.add(str(path.relative_to(root)))
    require(found == expected, 'Stat input snapshot inventory differs')
    for name, row in rows.items():
        require((root / 'source' / name).read_bytes() == read_receipt(row), 'Stat input snapshot changed')
    require((root / 'image-report.json').read_bytes() == image_raw and
            (root / 'transport-report.json').read_bytes() == proof_raw, 'Stat prerequisite snapshot changed')
    if full:
        verified = prerequisites(report['image_report']['path'], report['transport_report']['path'])
        for name in ('image_report', 'transport_report', 'stat_oracle_binding', 'stat_ancestor_binding'):
            same(verified[name], report[name], 'Recomputed stat prerequisite differs: ' + name)
        same(verified['view'], report['observer_view'], 'Recomputed stat observer view differs')
    require(read_receipt(report['image_report']) == image_raw and
            read_receipt(report['transport_report']) == proof_raw, 'Stat prerequisite changed during readback')
    return report['observer_view']

def launch_binding(output, case, machine, wrapper, image, fixture, module):
    output = Path(output); argv = machine['command']
    require(type(argv) is list and all(type(x) is str for x in argv), 'Stat QEMU argv is invalid')
    qmp = [value for value in argv if re.fullmatch(r'socket,id=qmp,fd=[0-9]+', value)]
    require(len(qmp) == 1 and int(qmp[0].rsplit('=', 1)[1]) >= 3, 'Stat QMP descriptor differs')
    bus = 'pci.0' if case['board'] == 'pc' else 'pcie.0'
    expected = [str(wrapper), '-machine', case['board'], '-accel', 'tcg', '-cpu', 'qemu64',
        '-smp', '1', '-m', str(case['ram_mib']) + 'M', '-nodefaults', '-no-user-config',
        '-display', 'none', '-serial', 'none', '-no-reboot', '-kernel', image['path'],
        '-blockdev', json.dumps(dict(driver='file', filename=fixture['image'],
            **{'node-name': 'ext2-file', 'read-only': False, 'auto-read-only': False})),
        '-blockdev', json.dumps(dict(driver='raw', file='ext2-file',
            **{'node-name': 'ext2', 'read-only': False, 'auto-read-only': False})),
        '-device', 'virtio-blk-pci-transitional,drive=ext2,num-queues=1,queue-size=1024,vectors=0,bus=' + bus + ',addr=4',
        '-chardev', 'file,id=debug,path=' + str(output / 'debug.log'),
        '-device', 'isa-debugcon,iobase=0xe9,chardev=debug', '-chardev', qmp[0],
        '-mon', 'chardev=qmp,mode=control', '-d', 'int', '-D', str(output / 'hardware.log')]
    if module is not None:
        expected += ['-initrd', str(module)]
    same(argv, expected, 'Actual stat QEMU argv differs')
    same(machine['image'], image, 'Stat machine image differs')
    require(machine['readonly_media'] is False, 'Original stat media policy differs')
    integer(machine['returncode'], 0, 'stat QEMU exit')
    integer(machine['timeout_seconds'], 300, 'stat QEMU timeout')
    require(machine['stopped_reason'] == 'user-owned-pause-loop' and
            machine['live_user_observed_at_cpl3'] is True, 'Stat machine observation boundary differs')
    return dict(complete_actual_argv_bound=True, image=image, board=case['board'], ram_mib=case['ram_mib'],
        argv_sha256=sha(json.dumps(argv, separators=(',', ':')).encode()), readonly_media=False,
        stopped_reason='user-owned-pause-loop')

def journal_binding(output, case, machine, view, fixture):
    """Bind all initial and independently predicted anonymous pages to QMP."""
    output = Path(output); journal = output / 'qmp.jsonl'
    records = [read_json(line) for line in journal.read_bytes().splitlines()]
    require(records and records[0]['kind'] == 'greeting', 'Missing stat QMP greeting')
    times = [row['monotonic_ns'] for row in records]
    require(all(type(n) is int for n in times) and times == sorted(times), 'Stat QMP time ordering differs')
    require(machine['started_monotonic_ns'] <= times[0] <= times[-1] <= machine['finished_monotonic_ns'],
            'Stat QMP journal is outside this execution')
    requests, replies = [], {}
    for row in records:
        require(row['kind'] in ('greeting', 'request', 'response'), 'Unknown stat QMP journal row')
        value = row['value']
        if row['kind'] == 'response' and 'id' in value:
            require(type(value['id']) is int and 1 <= value['id'] <= len(requests) and value['id'] not in replies,
                    'Stat QMP response is duplicated or precedes its request')
            require('return' in value and 'error' not in value, 'Stat QMP request did not succeed')
            replies[value['id']] = value['return']
        if row['kind'] != 'request':
            continue
        require(set(value) in ({'execute', 'id'}, {'execute', 'id', 'arguments'}), 'Stat QMP request fields differ')
        integer(value['id'], len(requests) + 1, 'stat QMP request sequence')
        execute = value['execute']
        require(execute in ('qmp_capabilities', 'human-monitor-command', 'stop', 'cont', 'query-status', 'quit'),
                'Stat QMP command is outside the read-only vocabulary')
        if execute == 'human-monitor-command':
            require(set(value['arguments']) == {'command-line'}, 'Stat HMP arguments differ')
            text = value['arguments']['command-line']
            require(text in ('info registers', 'info pic') or re.fullmatch(r'xp /[0-9]+gx 0x[0-9a-f]+', text) or
                    re.fullmatch(r'pmemsave 0x[0-9a-f]+ [0-9]+ "[^"\n]+"', text),
                    'Stat HMP command is outside the read-only vocabulary')
        else:
            require('arguments' not in value, 'Unexpected stat QMP arguments')
        requests.append(value)
    require(requests and requests[0]['execute'] == 'qmp_capabilities' and requests[-1]['execute'] == 'quit' and
            set(replies) == set(range(1, len(requests) + 1)), 'Stat QMP request/response closure differs')
    stops = [row['id'] for row in requests if row['execute'] == 'stop']
    require(stops, 'Missing stat external stop'); last_stop = stops[-1]
    require(not any(row['execute'] == 'cont' and row['id'] > last_stop for row in requests),
            'Stat QEMU resumed after final observation stop')
    require(any(row['execute'] == 'query-status' and row['id'] > last_stop and
                type(replies[row['id']]) is dict and replies[row['id']].get('running') is False
                for row in requests), 'Missing stat stopped-state readback')
    for name, command, filename in (('cpu_registers_snapshot', 'info registers', 'cpu-registers.txt'),
                                    ('pic_registers_snapshot', 'info pic', 'pic-registers.txt')):
        row = machine[name]; require(row['path'] == str(output / filename), 'Stat CPU/PIC path differs')
        text = read_receipt(row).decode()
        require(any(r['execute'] == 'human-monitor-command' and r['arguments']['command-line'] == command and
                    r['id'] > last_stop and replies[r['id']] == text for r in requests), 'Stat CPU/PIC reply differs')
        if command == 'info registers':
            same(support.cpu_registers(text), machine['cpu'], 'Stat full CPU parse differs')
    symbols = view['physical_binding']['symbols']
    loader, initial, claimed, expected = _predictions(machine, symbols, fixture)
    initial_pages, anonymous_pages = claimed['physical_pages'], sorted(expected['vm'].contents)
    require(len(initial_pages) == len(set(initial_pages)) == 6, 'Stat initial frame prediction differs')
    require(all(type(p) is int and p >= 0 and p % 4096 == 0 for p in initial_pages + anonymous_pages) and
            not set(initial_pages) & set(anonymous_pages), 'Stat page predictions overlap or are unaligned')
    same(machine['user_memory_dump_prediction'], dict(physical_pages=initial_pages, bytes=24576,
        from_actual_loader_records_and_independent_allocator=True, from_native_claim_receipt=False),
        'Stat initial pages were not independently predicted')
    same(machine['owned_stat_page_prediction'], dict(initial_frames=initial_pages, anonymous_frames=anonymous_pages,
        actual_loader_rows=loader['rows'], actual_loader_modules=loader['modules'],
        original_metadata_sha256=sha(initial['metadata']), from_requests_and_independent_allocator=True,
        from_native_reply_or_page_tables=False, includes_freed_pages_with_retained_contents=True),
        'Stat anonymous frames were not independently predicted')
    geometry = {'low-memory': (0, 1048576),
        'kernel-memory': (symbols['__kernel_start'], symbols['__kernel_end'] - symbols['__kernel_start']),
        'extra-metadata': (symbols['__kernel_end'], 0x5df000 - symbols['__kernel_end']),
        'dma-reservation': (0x5df000, 0xb000), 'context-reservation': (0x5ef000, 0x2000),
        'snapshot-reservation': (0x7ff000, 0x402000)}
    geometry.update({'allocated-user-' + n: (p, 4096) for n, p in zip(support.USER_FRAME_NAMES, initial_pages, strict=True)})
    geometry.update({f'owned-stat-anonymous-{p:08x}': (p, 4096) for p in anonymous_pages})
    require(len(loader['modules']) == int(bool(case['module_bytes'])), 'Stat module inventory differs')
    if case['module_bytes']:
        # predictions() uses the unchanged PMM parser: (start, end) pairs,
        # rather than the separate support.handoff() display dictionaries.
        module = loader['modules'][0]
        require(type(module) is tuple and len(module) == 2 and
                all(type(value) is int for value in module) and
                0 <= module[0] < module[1] <= 0xffffffff, 'Stat module endpoint pair differs')
        first, last = module
        integer(last - first, case['module_bytes'], 'stat module bytes')
        geometry['module-0'] = (first, last - first)
    declared = machine['dumps']; require(set(declared) == set(geometry), 'Complete stat dump inventory differs')
    expected_commands = {}
    def bind_dump(name, row, pair, directory, final):
        require((row['address'], row['bytes']) == pair and row['file']['path'] == str(directory / (name + '.bin')),
                'Stat dump geometry or path differs: ' + name)
        integer(row['bytes'], len(read_receipt(row['file'])), 'stat dump bytes')
        text = f'pmemsave 0x{row["address"]:x} {row["bytes"]} "{row["file"]["path"]}"'
        require(text not in expected_commands, 'Duplicate stat dump request')
        expected_commands[text] = (row, final)
    for name, pair in geometry.items():
        bind_dump(name, declared[name], pair, output, True)
    early_dir = output / 'user-memory-prediction'; early = read_json((early_dir / 'prediction.json').read_bytes())
    same(early['physical_pages'], initial_pages, 'Early stat initial frame prediction differs')
    require(early['from_actual_loader_records_and_independent_allocator'] is True and
            early['from_native_claim_receipt'] is False and early['physical_frame_contents_used_for_prediction'] is False,
            'Early stat allocation prediction used native results')
    early_geometry = {'low-memory': (0, 1048576),
        'extra-metadata': (symbols['__kernel_end'], 0x5df000 - symbols['__kernel_end']),
        'boot-request': (symbols['boot_request'], 32), 'boot-work': (symbols['boot_work'], 16384)}
    require(set(early['inputs']) == set(early_geometry), 'Stat early prediction input inventory differs')
    for name, pair in early_geometry.items():
        bind_dump(name, early['inputs'][name], pair, early_dir, False)
    observed = {}
    for request in requests:
        if request['execute'] != 'human-monitor-command':
            continue
        text = request['arguments']['command-line']
        if not text.startswith('pmemsave '):
            continue
        require(text in expected_commands and text not in observed, 'Unbound or duplicate stat memory dump')
        row, final = expected_commands[text]
        same(replies[request['id']], row['monitor_response'], 'Stat dump monitor response differs')
        require(not final or request['id'] > last_stop, 'Stat final dump precedes final stop')
        observed[text] = request['id']
    require(set(observed) == set(expected_commands), 'A stat dump lacks its QMP request')
    return dict(qmp_log=file_identity(journal), requests=len(requests), dump_requests=len(observed),
        anonymous_pages=len(anonymous_pages), initial_pages=6, complete_dump_request_response_binding=True,
        independent_anonymous_frame_prediction=True, guest_memory_or_register_writes=0)

def program_binding(output, program, case, frozen):
    output = Path(output); directory = output / 'program'
    require(program['path'] == str(directory / 'init.elf'), 'Stat program belongs to another case')
    raw = read_receipt({key: program[key] for key in ('path', 'bytes', 'sha256')})
    same(read_json((directory / 'program.json').read_bytes()), program, 'Saved stat program metadata differs')
    plan, pathname_bytes = program_plan(case['variant'])
    same(program['plan'], plan, 'Original stat syscall plan differs')
    integer(program['actual_syscall_goal'], len(plan), 'stat program call count')
    integer(program['frozen_monotonic_ns'], frozen, 'stat program freeze')
    integer(program['snapshot_record_bytes'], oracle.SNAPSHOT_BYTES, 'stat snapshot bytes')
    require(program['variant'] == case['variant'] and program['bad_magic'] is False and
            type(program['created_monotonic_ns']) is int and program['created_monotonic_ns'] > frozen,
            'Stat user program mode or freeze differs')
    integer(program['elf_kind'], 2, 'stat ELF kind')
    names = {'source': 'user.S', 'object': 'user.o', 'linked': 'user-linked.elf', 'syscall_plan': 'syscall-plan.bin', 'pathname_inputs': 'path-inputs.bin'}
    for name, filename in names.items():
        require(program[name]['path'] == str(directory / filename), 'Stat program input path differs')
        read_receipt(program[name])
    require(read_receipt(program['pathname_inputs']) == pathname_bytes, 'Stat binary pathname inputs differ')
    fields = ('nr', 'rdi', 'rsi', 'rdx', 'r10', 'r8', 'r9', 'action')
    require(read_receipt(program['syscall_plan']) == b''.join(support.words(*(row[n] for n in fields)) for row in plan),
            'Stat binary syscall plan differs')
    commands = common.json_value((directory / 'commands.json').read_bytes())
    same(commands, program['commands'], 'Stat user-program command journal differs')
    expected = [
        ('assemble-user', ['as', '--64', '-I', str(directory), '-o', str(directory / 'user.o'), str(directory / 'user.S')]),
        ('link-user', ['ld', '-nostdlib', '-z', 'noexecstack', '-Ttext=' + hex(program['entry']),
                       '--entry=_start', '-o', str(directory / 'user-linked.elf'), str(directory / 'user.o')]),
        ('disassemble-user', ['objdump', '-dr', str(directory / 'user-linked.elf')]),
    ]
    require(len(commands) == len(expected), 'Stat user-program command count differs')
    for row, (label, argv) in zip(commands, expected, strict=True):
        same(row['argv'], argv, 'Stat user-program actual argv differs'); integer(row['exit'], 0, 'user tool exit')
        for stream in ('stdout', 'stderr'):
            path = directory / (label + '.' + stream)
            require(row[stream] == str(path) and sha(path.read_bytes()) == row[stream + '_sha256'],
                    'Stat user-program tool output differs')
    return raw

def active_context_tail(machine, view):
    _, get = original.memory_reader(machine, view['physical_binding']['symbols'])
    tail = get('system_context', 122880)[81920:]
    require(tail == bytes(40960), 'Unused active-context tail was modified')
    return dict(complete_active_context_tail_bytes_compared=len(tail),
                complete_active_context_tail_sha256=sha(tail))


def check_case(output, case, result, report, view, *, replay):
    output = Path(output)
    require(result.get('status') == 'PASS', 'Original stat case did not pass')
    same(result['case'], case, 'Stat case inventory differs')
    same(result['runtime_image'], view['executable']['image'], 'Stat case image differs')
    program, fixture, machine = result['program'], result['fixture'], result['machine']
    frozen = report['all_inputs_frozen_monotonic_ns']
    raw = program_binding(output, program, case, frozen)
    same(fixture['program'], program, 'Stat fixture/program metadata differ')
    require(fixture['image'] == str(output / 'disk/ext2.img'), 'Stat disk belongs to another case')
    same(read_json((output / 'disk/runtime-fixture.json').read_bytes()), fixture, 'Saved stat fixture differs')
    same(read_json((output / 'machine.json').read_bytes()), machine, 'Saved stat machine differs')
    integer(fixture['block_size'], case['block_size'], 'stat ext2 block size')
    require(fixture['missing_second'] is False and result['program_created_after_runtime_and_observer_freeze'] is True and
            result['disk_unchanged'] is True and result['external_qmp_quit'] is True and
            result['guest_memory_or_register_mutation'] is False, 'Original stat execution scope differs')
    require(machine['started_monotonic_ns'] > program['created_monotonic_ns'] and
            machine['finished_monotonic_ns'] >= machine['stopped_monotonic_ns'] >= machine['started_monotonic_ns'],
            'Stat machine predates its input freeze')
    disk = Path(fixture['image']).read_bytes()
    require(sha(disk) == fixture['image_sha256'] == result['disk_before_sha256'] == result['disk_after_sha256'],
            'Stat backing disk changed')
    integer(result['backing_disk_bytes_compared'], len(disk), 'stat backing disk bytes')
    module = None
    if case['module_bytes']:
        module = output / 'module.bin'
        require(result['module']['path'] == str(module), 'Stat module belongs to another case')
        integer(len(read_receipt(result['module'])), case['module_bytes'], 'stat boot module bytes')
    else:
        require(result['module'] is None, 'Unexpected stat boot module')
    launch = launch_binding(output, case, machine, report['tools']['qemu']['path'],
                            view['executable']['image'], fixture, module)
    journal = journal_binding(output, case, machine, view, fixture)
    observations = result['observations']
    same(read_json((output / 'observations.json').read_bytes()), observations, 'Saved stat observations differ')
    if replay:
        with tempfile.TemporaryDirectory(prefix='hepta-current103-stat-replay-') as name:
            destination = Path(name)
            for filename in ('debug.log', 'hardware.log'):
                (destination / filename).write_bytes((output / filename).read_bytes())
            observed = _observe(destination, view, fixture, machine, module)
            same(observed, observations, 'Unchanged complete stat oracle replay differs')
            for filename in ('expected-calls.json', 'expected-memory.json'):
                require((destination / filename).read_bytes() == (output / filename).read_bytes(),
                        'Stat independent replay output differs: ' + filename)
    check_observations(case, observations)
    require(raw == read_receipt({k: program[k] for k in ('path', 'bytes', 'sha256')}),
            'Stat program changed during readback')
    tail = active_context_tail(machine, view)
    return dict(launch=launch, journal=journal, original_oracle_replayed=replay, **tail)


def check_observations(case, observations):
    if case['variant'] in ('a', 'b', 'c', 'd'):
        return retained.check_observations(case, observations)
    require(observations.get('status') == 'PASS' and observations.get('full_linux_acceptance') == 'HOLD',
            'Root observation status differs')
    rows = root_plan(case['variant']); meta = rows[:-1]
    successes = [r for r in meta if r['expected_errno'] == 0]
    roots = [r for r in successes if r.get('expected_inode') == 3]
    exact = dict(actual_syscalls=len(rows), completed_returns=len(rows), metadata_calls=len(meta),
        owned_stat_calls=0, legacy_metadata_calls=len(meta), owned_pathname_calls=0,
        stat_calls=sum((r['nr'] & 0xffffffff) == 4 for r in meta),
        lstat_calls=sum((r['nr'] & 0xffffffff) == 6 for r in meta),
        newfstatat_calls=sum((r['nr'] & 0xffffffff) == 262 for r in meta),
        successful_metadata_calls=len(successes), complete_stat_record_bytes_compared=144 * len(successes),
        complete_return_register_bytes_compared=160 * len(rows),
        exact_intermediate_snapshot_bytes=sum(r['snapshot_count'] for r in rows),
        ordinary_metadata_refusals=sum(r['expected_errno'] < 0 for r in meta),
        ordinary_root_records=len(roots), ordinary_root_record_bytes_compared=144 * len(roots),
        errno_returns=sum(r['expected_errno'] < 0 for r in meta), actual_supervisor_page_faults=0,
        native_copied_bytes=0, actual_positive_transfers=0, partial_metadata_transfers=0,
        zero_prefix_refusals=0, metadata_refusals=0, planner_refusals=0,
        complete_anonymous_physical_bytes_compared=0)
    for name, value in exact.items():
        integer(observations.get(name), value, 'fixed ordinary root case ' + name)
    for name in ('ordinary_root_metadata_qualified', 'original_integer_registers_preserved',
                 'legacy_copy_window_retained', 'expected_physical_addresses_from_loader_and_requests',
                 'all_anonymous_pages_released', 'initial_six_frames_retained',
                 'all_transferred_physical_pages_observed_in_full', 'permission_failures_checked_before_data_access',
                 'stat_abi_from_independent_specification', 'canonical_state_compared_at_final_observation',
                 'full_stat_required_for_zero_return', 'only_selected_legacy_output_record_changes'):
        require(observations.get(name) is True, 'Missing ordinary root observation: ' + name)
    for name in ('native_allocation_results_or_pte_bytes_used_as_expected', 'fault_recovery_qualified',
                 'complete_per_call_kernel_state_observed', 'general_usercopy_or_linux_compatibility_qualified',
                 'path_metadata_output_usercopy_qualified', 'path_input_owned_usercopy_qualified',
                 'file_cursor_checked_via_seek_returns', 'partial_prefix_retained_with_efault',
                 'complete_metadata_packet_restore_checked', 'complete_stage_snapshot_and_metadata_tail_checked'):
        require(observations.get(name) is False, 'Unsupported root-only observation: ' + name)
    for name in TOTAL_FIELDS + ROOT_TOTAL_FIELDS:
        require(type(observations.get(name)) is int and observations[name] >= 0,
                'Invalid ordinary root total: ' + name)


def totals(results, profile='root'):
    profile_variants(profile)
    if profile != 'root':
        return retained.totals(results, profile)
    require(len(results) == 4, 'The complete four-case root cohort is required')
    for case, result in zip(case_matrix(profile), results, strict=True):
        same(result['case'], case, 'Fixed root case order differs')
        require(result['status'] == 'PASS', 'A fixed root case failed')
        check_observations(case, result['observations'])
    values = {name: sum(r['observations'][name] for r in results) for name in TOTAL_FIELDS + ROOT_TOTAL_FIELDS}
    for name, wanted in (('actual_syscalls', 66), ('completed_returns', 66), ('metadata_calls', 62),
                         ('successful_metadata_calls', 32), ('ordinary_metadata_refusals', 30),
                         ('ordinary_root_records', 22), ('complete_return_register_bytes_compared', 10560)):
        integer(values[name], wanted, 'Complete ordinary root total ' + name)
    return dict(values, boots=4, guest_executions=4, owned_getcwd_syscalls=0)


def run(args):
    profile = getattr(args, 'profile', 'root')
    profile_variants(profile)
    output = Path(args.output).resolve(); output.mkdir(parents=True, exist_ok=False)
    report = dict(schema=SCHEMA, status='FAIL', output=str(output), validator=file_identity(__file__),
        profile=profile, bounded_owned_pathname_qualified=False,
        bounded_owned_stat_qualified=False, bounded_ordinary_root_stat_qualified=False, full_linux_acceptance='HOLD', native_object_count=103,
        original_101_retained=True, one_runtime_image_for_all_cases=True,
        complete_current_and_transport_verified=False, all_sources_tools_images_and_disks_reread=False,
        case_attempts=0, results=[], case_bindings=[], privileged_host_executions=0,
        **dict.fromkeys(FALSE_CLAIMS, False))
    def save():
        write_json(output / 'report.json', report)
    try:
        inputs = prerequisites(args.image_report, args.transport_report)
        report.update(image_report=inputs['image_report'], transport_report=inputs['transport_report'],
            observer_view=inputs['view'], stat_oracle_binding=inputs['stat_oracle_binding'],
            stat_ancestor_binding=inputs['stat_ancestor_binding'], complete_current_and_transport_verified=True)
        report['source_inputs'] = capture_inputs(output, inputs)
        report['tools'], report['qemu_binding'] = common.tool_records(args.qemu, args.qemu_binary)
        commands = []
        version = original.command(output, 'qemu-version', [args.qemu, '--version'], commands)
        require(b'10.0.13' in version, 'Qualified stat QEMU version differs')
        report.update(commands=commands, all_inputs_frozen_monotonic_ns=time.monotonic_ns()); save()
        for case in case_matrix(profile):
            report['case_attempts'] += 1; save()
            try:
                result = _run_case(output / case['name'], case, args, inputs['view'],
                                           report['all_inputs_frozen_monotonic_ns'])
            except BaseException:
                path = output / case['name'] / 'report.json'
                if path.is_file():
                    report['failed_case'] = file_identity(path)
                raise
            report['results'].append(result)
            report['case_bindings'].append(check_case(output / case['name'], case, result, report,
                                                       inputs['view'], replay=False)); save()
        report.update(totals(report['results'], profile))
        check_inputs(report, full=True); common.check_tools(report)
        require(len({row['runtime_image']['sha256'] for row in report['results']}) == 1,
                'Stat cases did not use a single current image')
        write_json(output / 'artifact-manifest.json', common.artifacts(output))
        report['artifact_manifest'] = file_identity(output / 'artifact-manifest.json')
        common.check_manifest(report)
        report.update(status='PASS', bounded_owned_stat_qualified=(profile != 'root'),
                       bounded_ordinary_root_stat_qualified=(profile == 'root'),
                      bounded_owned_pathname_qualified=(profile == 'owned-paths'),
                      all_sources_tools_images_and_disks_reread=True)
    except BaseException as error:
        report.update(status='FAIL', bounded_owned_stat_qualified=False,
                      bounded_ordinary_root_stat_qualified=False,
                      bounded_owned_pathname_qualified=False, error=repr(error)); raise
    finally:
        save()
    return report

def verify_saved(path):
    path = Path(path).resolve(); raw = path.read_bytes(); report = read_json(raw)
    require(report.get('schema') == SCHEMA and report.get('status') == 'PASS',
            'Expected completed current103 owned-stat qualification')
    require(path == Path(report['output']) / 'report.json' and str(Path(report['output']).resolve()) == report['output'],
            'Saved stat qualification path differs')
    profile = report.get('profile'); profile_variants(profile)
    require(report.get('bounded_owned_pathname_qualified') is (profile == 'owned-paths'),
            'Saved pathname qualification does not match its profile')
    require(report.get('bounded_owned_stat_qualified') is (profile != 'root') and
            report.get('bounded_ordinary_root_stat_qualified') is (profile == 'root'),
            'Saved stat qualification does not match its profile')
    for name in FALSE_CLAIMS:
        require(report.get(name) is False, 'Unsupported saved stat qualification: ' + name)
    for name in ('original_101_retained', 'one_runtime_image_for_all_cases',
                 'complete_current_and_transport_verified', 'all_sources_tools_images_and_disks_reread'):
        require(report.get(name) is True, 'Missing saved stat condition: ' + name)
    require(report.get('full_linux_acceptance') == 'HOLD', 'Saved stat scope differs')
    integer(report.get('native_object_count'), 103, 'stat image object count')
    integer(report.get('case_attempts'), 4, 'stat case attempts')
    integer(report.get('privileged_host_executions'), 0, 'stat privileged host executions')
    same(report['validator'], file_identity(__file__), 'Stat qualification verifier changed')
    view = check_inputs(report, full=True); common.check_tools(report); common.check_manifest(report)
    require(len(report['results']) == len(report['case_bindings']) == 4, 'Saved stat case inventory differs')
    for case, result, saved in zip(case_matrix(profile), report['results'], report['case_bindings'], strict=True):
        output = Path(report['output']) / case['name']
        same(read_json((output / 'report.json').read_bytes()), result, 'Saved stat case report differs')
        observed = check_case(output, case, result, report, view, replay=True)
        same(dict(observed, original_oracle_replayed=False), saved, 'Saved stat launch/journal binding differs')
    for name, value in totals(report['results'], profile).items():
        integer(report.get(name), value, name)
    check_inputs(report); common.check_tools(report); common.check_manifest(report)
    require(path.read_bytes() == raw, 'Stat report changed during saved replay')
    return dict(schema=SCHEMA + '.replay', status='PASS', report=common.receipt(path, raw),
        saved_guest_executions=4, new_guest_executions=0, new_compiler_invocations=0,
        unchanged_full_oracle_replays=4, bounded_owned_stat_qualified=(profile != 'root'),
        bounded_ordinary_root_stat_qualified=(profile == 'root'),
        profile=profile, bounded_owned_pathname_qualified=(profile == 'owned-paths'),
        default_runtime_integrated=False, full_linux_acceptance='HOLD')

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('image-report', 'transport-report', 'qemu', 'qemu-binary', 'output', 'verify-only'):
        parser.add_argument('--' + name, type=Path)
    parser.add_argument('--profile', choices=tuple(PROFILES),
                        help='root: ordinary e/f roots; metadata: original a/b; owned-paths: original c/d')
    args = parser.parse_args(argv)
    if args.verify_only is not None:
        require(all(getattr(args, name) is None for name in ('image_report', 'transport_report', 'qemu', 'qemu_binary', 'output', 'profile')),
                'Saved stat replay accepts no execution arguments')
        result = verify_saved(args.verify_only)
    else:
        args.profile = 'root' if args.profile is None else args.profile
        names = ('image_report', 'transport_report', 'qemu', 'qemu_binary', 'output')
        require(all(getattr(args, name) is not None for name in names),
                'Stat execution requires current image/transport reports, fixed QEMU and a fresh output')
        for name in names:
            setattr(args, name, getattr(args, name).resolve())
        report = run(args)
        result = dict(status=report['status'], report=file_identity(Path(report['output']) / 'report.json'),
            bounded_owned_stat_qualified=report['bounded_owned_stat_qualified'],
             bounded_ordinary_root_stat_qualified=report['bounded_ordinary_root_stat_qualified'], boots=report['boots'],
            actual_syscalls=report['actual_syscalls'], metadata_calls=report['metadata_calls'],
            profile=report['profile'], bounded_owned_pathname_qualified=report['bounded_owned_pathname_qualified'],
            native_copied_bytes=report['native_copied_bytes'], full_linux_acceptance='HOLD')
    print(json.dumps(result, sort_keys=True)); return result
