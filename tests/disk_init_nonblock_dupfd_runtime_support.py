#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Additional input-only F_DUPFD histories over the frozen NONBLOCK105 image."""
from __future__ import annotations
import ast,copy,struct,time
from pathlib import Path
import disk_init_nonblock_runtime_support as original
support,stat,fixtures=original.support,original.stat,original.fixtures
ROOT,sha,identity,words=original.ROOT,original.sha,original.identity,original.words
PAGE,ANON,MASK=original.PAGE,original.ANON,original.MASK
FIELDS=original.FIELDS
VARIANT='dupfd'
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
    seeds|={Path(__file__).resolve(),test_root/'tests/test_disk_init_nonblock_dupfd_runtime.py',
        test_root/'tests/linux_nonblock_pinned_history_reference.py',
        test_root/'tests/linux_reference/nonblock_history_supervisor.c'}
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
    assert variant==VARIANT
    rows=[]
    def add(label,nr,rdi=0,rsi=0,rdx=0,r10=0,r8=0,r9=0):
        rows.append(dict(label=label,nr=nr&MASK,rdi=rdi&MASK,rsi=rsi&MASK,rdx=rdx&MASK,
            r10=r10&MASK,r8=r8&MASK,r9=r9&MASK,action=0))
    def getfl(label,fd):add(label,72,fd,3)
    def getfd(label,fd):add(label,72,fd,1)
    def setfl(label,fd,flags):add(label,72,fd,4,flags)
    add('allocate-full-buffer-observations',9,0,0,3,0x22,MASK)
    add('open-source-alpha-nonblock',2,support.COPY+32,2|2048)
    add('set-source-cloexec',72,0,2,1)
    add('dupfd-skips-lower-hole',72,0,0,2)
    add('dupfd-cloexec-skips-occupied-minimum',72,0,1030,2)
    getfd('source-cloexec-retained',0)
    getfd('plain-alias-cloexec-clear',2)
    getfd('cloexec-alias-set',3)
    getfl('plain-alias-shares-nonblock',2)
    setfl('enable-shared-append-via-plain',2,2048|1024)
    getfl('cloexec-alias-observes-append',3)
    add('clear-cloexec-on-cloexec-alias',72,3,2,0)
    getfd('source-cloexec-still-set',0)
    getfd('changed-alias-cloexec-clear',3)
    add('position-cursor-through-plain',8,2,11,0)
    add('read-through-cloexec-alias',0,3,support.COPY+128,5)
    add('source-shares-read-cursor',8,0,0,1)
    setfl('clear-append-keep-nonblock-via-alias',3,2048)
    add('close-original-source',3,0)
    getfl('plain-alias-survives-source-close',2)
    add('dupfd-reuses-lowest-closed-slot',72,3,0,0)
    add('dupfd-cloexec-fills-lower-hole',72,2,1030,1)
    getfd('reused-plain-fd-cloexec-clear',0)
    getfd('new-cloexec-fd-is-independent',1)
    add('close-first-plain-alias',3,2)
    add('close-first-cloexec-alias',3,3)
    getfl('new-alias-still-shares-nonblock',1)
    getfl('closed-plain-fd-rejected',2)
    setfl('clear-shared-nonblock-via-plain',0,0)
    getfl('cloexec-alias-observes-clear',1)
    setfl('set-shared-nonblock-via-cloexec',1,2048)
    getfl('plain-alias-observes-set',0)
    add('close-reused-plain-fd',3,0)
    add('close-last-shared-description',3,1)
    add('reopen-alpha-after-final-release',2,support.COPY+32,2)
    getfl('new-lifetime-has-no-stale-bit',0)
    setfl('enable-new-lifetime-nonblock',0,2048)
    add('dupfd-cloexec-new-lifetime',72,0,1030,3)
    add('close-new-lifetime-source',3,0)
    getfl('live-nonblock-before-terminal',3)
    add('terminal-with-live-cloexec-nonblock-alias',60,89)
    rows[0]['rsi']=RETURNS*PAGE
    assert len(rows)==CALLS and len({row['label'] for row in rows})==CALLS
    assert support.RESULT_OFFSET+160*RETURNS<support.SCRATCH_OFFSET
    assert support.HASH_OFFSET+8*RETURNS<=support.DATA_BYTES
    assert all(set(row)=={'label',*FIELDS} for row in rows)
    assert {row['nr'] for row in rows}<={0,2,3,8,9,60,72}
    assert all(0<=row['rdi']<8 for row in rows if row['nr'] in (0,3,8,72))
    duplicated=[(row['rdi'],row['rsi'],row['rdx']) for row in rows
        if row['nr']==72 and row['rsi'] in (0,1030)]
    assert duplicated==[(0,0,2),(0,1030,2),(3,0,0),(2,1030,1),(0,1030,3)]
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
    assert rows[-1]['nr']==60 and result['actual_syscall_goal']==len(rows)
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
        completion='actual syscall60 with a live NONBLOCK alias; external read-only QMP observation')
    support.write_json(output/'program.json',result)
    return result

def semantic_witnesses(program,linux):
    rows=plan(program['variant'])
    assert program['plan']==rows and linux['target_history_syscalls']==CALLS
    observed=linux['observed']['rows']
    assert len(observed)==RETURNS
    by_label={row['label']:row['signed_result'] for row in observed}
    assert len(by_label)==RETURNS
    flags=32768|2|2048
    required={
        'open-source-alpha-nonblock':0,'set-source-cloexec':0,
        'dupfd-skips-lower-hole':2,'dupfd-cloexec-skips-occupied-minimum':3,
        'source-cloexec-retained':1,'plain-alias-cloexec-clear':0,'cloexec-alias-set':1,
        'plain-alias-shares-nonblock':flags,'enable-shared-append-via-plain':0,
        'cloexec-alias-observes-append':flags|1024,'clear-cloexec-on-cloexec-alias':0,
        'source-cloexec-still-set':1,'changed-alias-cloexec-clear':0,
        'position-cursor-through-plain':11,'read-through-cloexec-alias':5,
        'source-shares-read-cursor':16,'clear-append-keep-nonblock-via-alias':0,
        'close-original-source':0,'plain-alias-survives-source-close':flags,
        'dupfd-reuses-lowest-closed-slot':0,'dupfd-cloexec-fills-lower-hole':1,
        'reused-plain-fd-cloexec-clear':0,'new-cloexec-fd-is-independent':1,
        'close-first-plain-alias':0,'close-first-cloexec-alias':0,
        'new-alias-still-shares-nonblock':flags,'closed-plain-fd-rejected':-9,
        'clear-shared-nonblock-via-plain':0,'cloexec-alias-observes-clear':32768|2,
        'set-shared-nonblock-via-cloexec':0,'plain-alias-observes-set':flags,
        'close-reused-plain-fd':0,'close-last-shared-description':0,
        'reopen-alpha-after-final-release':0,'new-lifetime-has-no-stale-bit':32768|2,
        'enable-new-lifetime-nonblock':0,'dupfd-cloexec-new-lifetime':3,
        'close-new-lifetime-source':0,'live-nonblock-before-terminal':flags}
    assert set(required)=={row['label'] for row in rows[1:-1]}
    assert all(by_label[label]==value for label,value in required.items())
    fd=linux['observed']['final_descriptors']
    assert len(fd)==8 and fd[3]==dict(fd=3,status_flags=flags,descriptor_flags=1,cursor=0)
    assert all(row['status_flags']==row['descriptor_flags']==row['cursor']==-9
        for row in fd if row['fd']!=3)
    assert linux['actual_process_returncode']==rows[-1]['rdi']==89
    assert [item['name'] for item in linux['files']]==['alpha','beta']
    for item in linux['files']:
        assert Path(item['final']['path']).read_bytes()==Path(item['initial']['path']).read_bytes()
    return dict(variant=VARIANT,witnesses=len(required),input_only_plan_rows=CALLS,
        fcntl_dupfd_calls=2,fcntl_dupfd_cloexec_calls=3,
        descriptor_domain=[0,1,2,3],minimum_skips_lower_hole=True,
        occupied_minimum_advances_to_next_free_descriptor=True,
        shared_nonblock_and_append_flags=True,cloexec_is_independent_per_descriptor=True,
        descriptor_cloexec_does_not_control_status_flags=True,
        surviving_aliases_preserve_nonblock_after_source_close=True,
        shared_cursor_read_bytes=5,shared_cursor_after_read=16,
        final_close_and_reopen_clears_prior_nonblock=True,
        expected_live_alias_before_exit=3,observed_live_alias=fd[3],
        live_cloexec_nonblock_alias_closed_by_actual_exit=True,
        original_payload_files_unchanged=True)
