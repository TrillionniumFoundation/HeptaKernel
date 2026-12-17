#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Input-only dup3/close_range/exit_group histories for the NONBLOCK105 image."""
from __future__ import annotations
import ast,copy,struct,time
from pathlib import Path
import disk_init_nonblock_runtime_support as original
support,stat,fixtures=original.support,original.stat,original.fixtures
ROOT,sha,identity,words=original.ROOT,original.sha,original.identity,original.words
PAGE,ANON,MASK=original.PAGE,original.ANON,original.MASK
FIELDS=original.FIELDS
VARIANTS=('dup3','range')
CALLS=41
RETURNS=40
# These helpers consume the actual authored plan and immutable observations.
# Their original source and algorithms are preserved and snapshotted.
pattern=original.pattern
memory_reader=original.memory_reader
resources=original.resources
frame_dumper=original.frame_dumper
registers=original.registers
copy_hash=original.copy_hash
expected_user_pages=original.expected_user_pages
canonical_after_exit=original.canonical_after_exit


def source_roots():
    """Keep the frozen runtime and newly authored tests at their real roots."""
    return dict(runtime=Path(original.ROOT).resolve(),
        additional_tests=Path(__file__).resolve().parents[1])


def source_paths():
    """Freeze the two explicit source roots without rebasing original files."""
    roots=source_roots();runtime_root=roots['runtime'];test_root=roots['additional_tests']
    assert Path(original.__file__).resolve()==runtime_root/'tests/disk_init_nonblock_runtime_support.py'
    assert Path(support.__file__).resolve()==runtime_root/'tests/disk_init_runtime_support.py'
    seeds={Path(path).resolve() for path in original.source_paths()}
    assert all(path.is_relative_to(runtime_root) for path in seeds)
    seeds|={Path(__file__).resolve(),test_root/'tests/test_disk_init_nonblock_lifecycle_runtime.py',
        test_root/'tests/linux_nonblock_lifecycle_runtime_reference.py',
        test_root/'tests/linux_nonblock_lifecycle_pinned_reference.py',
        test_root/'tests/linux_reference/nonblock_lifecycle_runtime_init.c',
        runtime_root/'tests/linux_reference/nonblock_history_supervisor.c'}
    allowed=sorted(set(roots.values()))
    assert all(path.is_file() and any(path.is_relative_to(root) for root in allowed) for path in seeds)
    pending=[path for path in seeds if path.suffix=='.py'];seen=set(seeds)
    while pending:
        path=pending.pop()
        assert path.is_file() and any(path.is_relative_to(root) for root in allowed)
        for node in ast.walk(ast.parse(path.read_bytes())):
            names=[]
            if isinstance(node,ast.Import):names=[a.name for a in node.names]
            elif isinstance(node,ast.ImportFrom) and node.module:
                names=[node.module,*(node.module+'.'+a.name for a in node.names)]
            for name in names:
                suffix=Path(*name.split('.')).with_suffix('.py')
                for root in allowed:
                    for candidate in (root/suffix,root/'tests'/suffix,root/'tools'/suffix):
                        if candidate.is_file() and candidate not in seen:
                            seen.add(candidate);pending.append(candidate)
    return sorted(seen)


def plan(variant):
    assert variant in VARIANTS
    rows=[]
    def add(label,nr,rdi=0,rsi=0,rdx=0,r10=0,r8=0,r9=0):
        rows.append(dict(label=label,nr=nr&MASK,rdi=rdi&MASK,rsi=rsi&MASK,rdx=rdx&MASK,
            r10=r10&MASK,r8=r8&MASK,r9=r9&MASK,action=0))
    def getfl(label,fd):add(label,72,fd,3)
    def getfd(label,fd):add(label,72,fd,1)
    def setfl(label,fd,flags):add(label,72,fd,4,flags)
    add('allocate-full-buffer-observations',9,0,0,3,0x22,MASK)
    if variant=='dup3':
        add('open-source-alpha-nonblock',2,support.COPY+32,2|2048)
        add('set-source-cloexec',72,0,2,1)
        add('open-victim-beta-append-nonblock',2,support.COPY+64,2|1024|2048)
        add('dup3-replaces-last-beta-description',292,0,1,524288)
        getfl('replacement-inherits-source-not-victim-flags',1)
        getfd('replacement-target-cloexec-set',1)
        add('immediate-reuse-victim-slot-blocking',2,support.COPY+64,2)
        getfl('immediate-reuse-has-no-stale-nonblock',2)
        add('close-reused-victim-slot',3,2)
        add('clear-target-cloexec',72,1,2,0)
        getfd('source-cloexec-independent',0)
        add('dup3-distinct-aliases-already-share-ofd',292,0,1,524288)
        getfd('same-ofd-target-cloexec-updated',1)
        add('dup3-new-plain-alias',292,1,2,0)
        getfd('new-plain-alias-cloexec-clear',2)
        setfl('set-shared-append-via-plain-alias',2,2048|1024)
        getfl('source-observes-shared-append',0)
        add('position-shared-cursor',8,2,7,0)
        add('read-through-cloexec-alias',0,1,support.COPY+128,5)
        add('source-observes-read-cursor',8,0,0,1)
        setfl('clear-shared-append-keep-nonblock',1,2048)
        getfl('plain-alias-observes-append-clear',2)
        add('write-through-plain-alias',1,2,support.COPY+128,3)
        add('source-observes-write-cursor',8,0,0,1)
        add('dup3-self-is-invalid',292,0,0,0)
        getfd('self-error-preserves-source-cloexec',0)
        add('dup3-invalid-flags',292,0,1,1)
        getfd('flag-error-preserves-target-cloexec',1)
        add('dup3-closed-source',292,7,2,524288)
        getfd('bad-source-preserves-plain-target',2)
        add('close-original-source',3,0)
        getfl('surviving-alias-keeps-nonblock',1)
        add('close-range-releases-last-two-aliases',436,1,2,0)
        add('reopen-source-after-last-alias-release',2,support.COPY+32,2)
        getfl('new-source-lifetime-has-no-stale-bit',0)
        setfl('enable-new-source-lifetime-nonblock',0,2048)
        add('dup3-new-lifetime-cloexec-alias',292,0,3,524288)
        add('close-new-lifetime-source',3,0)
        getfl('live-nonblock-before-exit-group',3)
        add('exit-group-with-live-cloexec-alias',231,original.HIGH|101)
    else:
        add('open-alpha-nonblock',2,support.COPY+32,2|2048)
        add('dup3-alpha-plain-alias',292,0,2,0)
        add('dup3-alpha-cloexec-alias',292,0,3,524288)
        add('open-independent-beta-append-nonblock',2,support.COPY+64,2|1024|2048)
        add('mark-range-cloexec-without-closing',436,1,2,4)
        getfd('selected-alpha-alias-cloexec-set',2)
        getfd('selected-beta-cloexec-set',1)
        getfd('outside-source-cloexec-unchanged',0)
        getfl('outside-alias-keeps-shared-nonblock',3)
        setfl('set-alpha-shared-append',2,2048|1024)
        getfl('source-sees-alpha-shared-append',0)
        getfl('independent-beta-flags-unchanged',1)
        add('close-selected-alpha-alias-range',436,2,3,0)
        getfl('outside-alpha-survivor-keeps-flags',0)
        getfl('closed-selected-alpha-alias-rejected',2)
        getfd('closed-selected-cloexec-alias-rejected',3)
        add('reversed-close-range-is-invalid',436,3,2,0)
        add('unknown-close-range-flag-is-invalid',436,0,1,1)
        getfl('range-errors-preserve-alpha-flags',0)
        getfd('range-errors-preserve-beta-cloexec',1)
        add('close-last-alpha-description',436,0,0,0)
        add('reopen-alpha-blocking-after-range-close',2,support.COPY+32,2)
        getfl('reopened-alpha-has-no-stale-bit',0)
        getfl('beta-survives-alpha-lifetime-end',1)
        setfl('enable-reopened-alpha-nonblock',0,2048)
        add('read-reopened-alpha',0,0,support.COPY+128,7)
        add('reopened-alpha-read-cursor',8,0,0,1)
        setfl('clear-beta-append-keep-nonblock',1,2048)
        add('position-beta-cursor',8,1,5,0)
        add('write-beta-without-append',1,1,support.COPY+128,4)
        add('beta-write-cursor',8,1,0,1)
        add('mark-both-live-descriptions-and-holes-cloexec',436,0,3,4)
        getfd('reopened-alpha-cloexec-marked',0)
        getfl('alpha-status-survives-cloexec-range',0)
        getfd('beta-cloexec-retained',1)
        getfl('beta-status-survives-cloexec-range',1)
        add('dup3-after-cloexec-range-clears-new-target',292,1,2,0)
        getfd('post-range-plain-alias-cloexec-clear',2)
        getfl('post-range-alias-shares-beta-status',2)
        add('exit-group-with-two-live-nonblock-ofds',231,original.HIGH|103)
    rows[0]['rsi']=RETURNS*PAGE
    assert len(rows)==CALLS and len({row['label'] for row in rows})==CALLS
    assert support.RESULT_OFFSET+160*RETURNS<support.SCRATCH_OFFSET
    assert support.HASH_OFFSET+8*RETURNS<=support.DATA_BYTES
    assert all(set(row)=={'label',*FIELDS} for row in rows)
    assert {row['nr'] for row in rows}<={0,1,2,3,8,9,72,292,436,231}
    assert all(row['rdi']&0xffffffff<8 for row in rows if row['nr'] in (0,1,3,8,72,292,436))
    assert all(row['rsi']&0xffffffff<8 for row in rows if row['nr'] in (292,436))
    assert rows[-1]['nr']==231 and rows[-1]['rdi']>>32 and rows[-1]['rdi']&255 in (101,103)
    assert sum(row['nr']==292 for row in rows)==(7 if variant=='dup3' else 3)
    assert sum(row['nr']==436 for row in rows)==(1 if variant=='dup3' else 6)
    assert not any(row['nr']==436 and row['rdx']&2 for row in rows)
    return rows


def user_program(output,frozen,variant):
    """Keep the original raw-register loop; replace only its snapshot copier."""
    rows=plan(variant);output=Path(output)
    result=stat.user_program(output,frozen,variant,rows=rows)
    original=copy.deepcopy(result)
    source=Path(result['source']['path']).read_text()
    begin='    movq 56(%rbx),%rcx\n    shrq $16,%rcx\n'
    end='.Lsnapshot_done:\n'
    assert source.count(begin)==source.count(end)==1
    first,last=source.index(begin),source.index(end)
    assert first<last
    replacement='''    movq USER_COUNTER,%rdi
    shlq $12,%rdi
    addq $0x40200000,%rdi
    movl $COPY_BASE,%esi
    movl $512,%ecx
    rep movsq
'''
    modified=source[:first]+replacement+source[last:]
    assert modified.count('    syscall\n')==1
    assert rows[-1]['nr']==231 and result['actual_syscall_goal']==len(rows)
    source_path=output/'user-full-observations.S';source_path.write_text(modified)
    obj,linked=output/'user-full-observations.o',output/'user-full-observations.elf'
    commands=[]
    fixtures.command(output,'assemble-full-observations',
        ['as','--64','-I',output,'-o',obj,source_path],commands)
    fixtures.command(output,'link-full-observations',
        ['ld','-nostdlib','-z','noexecstack','-Ttext='+hex(result['entry']),'--entry=_start','-o',linked,obj],commands)
    fixtures.command(output,'disassemble-full-observations',['objdump','-dr',linked],commands)
    parsed=support.elf(linked.read_bytes());code=parsed['sections']['.text']['data']
    symbols={name:parsed['symbols'][name]['value'] for name in result['symbols']}
    assert result['entry_offset']+len(code)<=PAGE
    assert code[symbols['user_syscall']-result['entry']:symbols['user_return']-result['entry']]==b'\x0f\x05'
    image=bytearray(Path(result['path']).read_bytes())
    prefix=bytes(image[:176]);image[:PAGE]=bytes(PAGE);image[:176]=prefix
    struct.pack_into('<Q',image,96,result['entry_offset']+len(code))
    image[result['entry_offset']:result['entry_offset']+len(code)]=code
    assert support.disk.elf_oracle.reference(bytes(image))==0
    path=output/'init-full-observations.elf';path.write_bytes(image)
    support.write_json(output/'template-program.json',original)
    result.update(path=str(path),bytes=len(image),sha256=sha(image),symbols=symbols,
        code_sha256=sha(code),code_bytes=len(code),code_file_bytes=result['entry_offset']+len(code),
        source=identity(source_path),object=identity(obj),linked=identity(linked),
        commands=[*original['commands'],*commands],template_program=identity(output/'template-program.json'),
        template_source=original['source'],completed_return_goal=len(rows)-1,
        snapshot_record_bytes=PAGE,snapshot_virtual_base=ANON,snapshot_pages=len(rows)-1,
        snapshot_bounds=[ANON,ANON+(len(rows)-1)*PAGE],
        snapshot_program_transform=dict(original_start=first,original_end=last,
            original_fragment_sha256=sha(source[first:last].encode()),
            replacement_sha256=sha(replacement.encode()),only_snapshot_copier_replaced=True),
        created_monotonic_ns=time.monotonic_ns(),
        completion='actual syscall231 with live NONBLOCK OFDs; external read-only QMP observation')
    support.write_json(output/'program.json',result)
    return result

def semantic_witnesses(program,linux):
    variant=program['variant'];rows=plan(variant)
    assert program['plan']==rows and linux['target_history_syscalls']==CALLS
    assert linux['terminal_syscall_number']==231
    observed=linux['observed']['rows'];assert len(observed)==RETURNS
    by_label={row['label']:row['signed_result'] for row in observed}
    assert len(by_label)==RETURNS
    flags=32768|2|2048
    if variant=='dup3':
        required={
            'open-source-alpha-nonblock':0,'set-source-cloexec':0,
            'open-victim-beta-append-nonblock':1,'dup3-replaces-last-beta-description':1,
            'replacement-inherits-source-not-victim-flags':flags,'replacement-target-cloexec-set':1,
            'immediate-reuse-victim-slot-blocking':2,'immediate-reuse-has-no-stale-nonblock':32768|2,
            'close-reused-victim-slot':0,'clear-target-cloexec':0,'source-cloexec-independent':1,
            'dup3-distinct-aliases-already-share-ofd':1,'same-ofd-target-cloexec-updated':1,
            'dup3-new-plain-alias':2,'new-plain-alias-cloexec-clear':0,
            'set-shared-append-via-plain-alias':0,'source-observes-shared-append':flags|1024,
            'position-shared-cursor':7,'read-through-cloexec-alias':5,'source-observes-read-cursor':12,
            'clear-shared-append-keep-nonblock':0,'plain-alias-observes-append-clear':flags,
            'write-through-plain-alias':3,'source-observes-write-cursor':15,
            'dup3-self-is-invalid':-22,'self-error-preserves-source-cloexec':1,
            'dup3-invalid-flags':-22,'flag-error-preserves-target-cloexec':1,
            'dup3-closed-source':-9,'bad-source-preserves-plain-target':0,
            'close-original-source':0,'surviving-alias-keeps-nonblock':flags,
            'close-range-releases-last-two-aliases':0,'reopen-source-after-last-alias-release':0,
            'new-source-lifetime-has-no-stale-bit':32768|2,'enable-new-source-lifetime-nonblock':0,
            'dup3-new-lifetime-cloexec-alias':3,'close-new-lifetime-source':0,
            'live-nonblock-before-exit-group':flags}
        live={3:dict(fd=3,status_flags=flags,descriptor_flags=1,cursor=0)}
        changed_file,offset,length,label='alpha',12,3,'write-through-plain-alias'
    else:
        required={
            'open-alpha-nonblock':0,'dup3-alpha-plain-alias':2,'dup3-alpha-cloexec-alias':3,
            'open-independent-beta-append-nonblock':1,'mark-range-cloexec-without-closing':0,
            'selected-alpha-alias-cloexec-set':1,'selected-beta-cloexec-set':1,
            'outside-source-cloexec-unchanged':0,'outside-alias-keeps-shared-nonblock':flags,
            'set-alpha-shared-append':0,'source-sees-alpha-shared-append':flags|1024,
            'independent-beta-flags-unchanged':flags|1024,'close-selected-alpha-alias-range':0,
            'outside-alpha-survivor-keeps-flags':flags|1024,
            'closed-selected-alpha-alias-rejected':-9,'closed-selected-cloexec-alias-rejected':-9,
            'reversed-close-range-is-invalid':-22,'unknown-close-range-flag-is-invalid':-22,
            'range-errors-preserve-alpha-flags':flags|1024,'range-errors-preserve-beta-cloexec':1,
            'close-last-alpha-description':0,'reopen-alpha-blocking-after-range-close':0,
            'reopened-alpha-has-no-stale-bit':32768|2,'beta-survives-alpha-lifetime-end':flags|1024,
            'enable-reopened-alpha-nonblock':0,'read-reopened-alpha':7,'reopened-alpha-read-cursor':7,
            'clear-beta-append-keep-nonblock':0,'position-beta-cursor':5,
            'write-beta-without-append':4,'beta-write-cursor':9,
            'mark-both-live-descriptions-and-holes-cloexec':0,'reopened-alpha-cloexec-marked':1,
            'alpha-status-survives-cloexec-range':flags,'beta-cloexec-retained':1,
            'beta-status-survives-cloexec-range':flags,
            'dup3-after-cloexec-range-clears-new-target':2,
            'post-range-plain-alias-cloexec-clear':0,'post-range-alias-shares-beta-status':flags}
        live={0:dict(fd=0,status_flags=flags,descriptor_flags=1,cursor=7),
              1:dict(fd=1,status_flags=flags,descriptor_flags=1,cursor=9),
              2:dict(fd=2,status_flags=flags,descriptor_flags=0,cursor=9)}
        changed_file,offset,length,label='beta',5,4,'write-beta-without-append'
    assert set(required)=={row['label'] for row in rows[1:-1]} and len(required)==39
    assert all(by_label[name]==value for name,value in required.items())
    descriptors=linux['observed']['final_descriptors']
    assert len(descriptors)==8 and [row['fd'] for row in descriptors]==list(range(8))
    for row in descriptors:
        if row['fd'] in live:assert row==live[row['fd']]
        else:assert row['status_flags']==row['descriptor_flags']==row['cursor']==-9
    assert linux['actual_process_returncode']==rows[-1]['rdi']&255
    assert [item['name'] for item in linux['files']]==['alpha','beta']
    index=next(index for index,row in enumerate(rows) if row['label']==label)
    for item in linux['files']:
        expected=bytearray(Path(item['initial']['path']).read_bytes())
        assert len(expected)>offset+length
        if item['name']==changed_file:expected[offset:offset+length]=pattern(index)[128:128+length]
        assert Path(item['final']['path']).read_bytes()==bytes(expected)
        assert bytes.fromhex(item['final_hex'])==bytes(expected)
    return dict(variant=variant,witnesses=len(required),input_only_plan_rows=CALLS,
        dup3_calls=sum(row['nr']==292 for row in rows),
        close_range_calls=sum(row['nr']==436 for row in rows),exit_group_calls=1,
        close_range_supported_flags=[0,4],close_range_unshare_qualified=False,
        descriptor_domain=list(range(8)),shared_nonblock_and_append_flags=True,
        cloexec_is_independent_per_descriptor=True,lifecycle_reuse_exercised=True,
        same_ofd_distinct_fd_dup3_exercised=variant=='dup3',
        immediate_victim_ofd_reuse_exercised=variant=='dup3',
        cloexec_range_preserves_ofds_and_only_marks_selected_fds=variant=='range',
        cloexec_range_holes_do_not_force_new_dup3_cloexec=variant=='range',
        close_range_keeps_surviving_ofd_flags=variant=='range',
        actual_file_IO_and_shared_cursors_exercised=True,
        complete_final_files_compared=2,changed_file=changed_file,
        overwritten_file_offset=offset,overwritten_file_bytes=length,
        expected_live_descriptors_before_exit=sorted(live),observed_live_descriptors=list(live.values()),
        live_nonblock_ofds_before_exit=1 if variant=='dup3' else 2,
        terminal_syscall_number=231,terminal_status_input=rows[-1]['rdi'],
        actual_exit_status=rows[-1]['rdi']&255,high_exit_status_bits_exercised=True)


