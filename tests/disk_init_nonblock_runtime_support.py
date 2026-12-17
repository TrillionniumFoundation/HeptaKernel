#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Input histories, full-page user observations and independent resource models."""
from __future__ import annotations
import ast,copy,struct,time
from pathlib import Path
import disk_init_runtime_support as support
import disk_init_owned_stat_runtime_support as stat
import disk_init_usercopy_runtime_support as memory_reference
import disk_init_pmm_observer as pmm
import test_disk_init_mprotect_runtime as vm_reference
import ext2_fixture_support as fixtures
ROOT,sha,identity,words=support.ROOT,support.sha,support.identity,support.words
PAGE,ANON,MASK,HIGH=4096,0x40200000,(1<<64)-1,0x13579bdf00000000
FIELDS=('nr','rdi','rsi','rdx','r10','r8','r9','action')


def source_paths():
    """A fixed recursive source graph; later imported observers add no inputs."""
    roots={Path(__file__).resolve(),ROOT/'tests/test_disk_init_nonblock_runtime.py',
        ROOT/'tests/linux_nonblock_runtime_reference.py',
        ROOT/'tests/linux_reference/nonblock_runtime_init.c'}
    pending=[path for path in roots if path.suffix=='.py'];seen=set(roots)
    while pending:
        path=pending.pop()
        assert path.is_relative_to(ROOT) and path.is_file()
        for node in ast.walk(ast.parse(path.read_bytes())):
            names=[]
            if isinstance(node,ast.Import):names=[a.name for a in node.names]
            elif isinstance(node,ast.ImportFrom) and node.module:
                names=[node.module,*(node.module+'.'+a.name for a in node.names)]
            for name in names:
                suffix=Path(*name.split('.')).with_suffix('.py')
                for candidate in (ROOT/suffix,ROOT/'tests'/suffix,ROOT/'tools'/suffix):
                    if candidate.is_file() and candidate not in seen:
                        seen.add(candidate);pending.append(candidate)
    return sorted(seen)


def plan(variant):
    rows=[]
    def add(label,nr,rdi=0,rsi=0,rdx=0,r10=0,r8=0,r9=0):
        rows.append(dict(label=label,nr=nr&MASK,rdi=rdi&MASK,rsi=rsi&MASK,rdx=rdx&MASK,
            r10=r10&MASK,r8=r8&MASK,r9=r9&MASK,action=0))
    def getfl(label,fd):add(label,72,fd,3)
    def getfd(label,fd):add(label,72,fd,1)
    def setfl(label,fd,flags):add(label,72,fd,4,flags)
    def cursor(label,fd):add(label,8,fd,0,1)
    add('allocate-full-buffer-observations',9,0,0,3,0x22,MASK)
    if variant=='a':
        add('open-nonblock-alpha',2,support.COPY+32,2|2048)
        add('bounded-file-before-append',77,0,64)
        add('duplicate-alpha',32,0)
        getfl('original-initial-flags',0);getfl('alias-initial-flags',1)
        add('set-original-cloexec',72,0,2,1)
        getfd('alias-cloexec-independent',1);getfd('original-cloexec-set',0)
        add('position-shared-cursor',8,0,17)
        add('nonblock-sequential-write',1,1,support.COPY+128,7)
        cursor('cursor-after-write',0)
        add('nonblock-sequential-read',0,1,support.COPY+128,9)
        cursor('cursor-after-read',0)
        setfl('enable-shared-append',1,2048|1024)
        getfl('shared-append-observed',0)
        add('positional-write-with-append',18,0,support.COPY+129,5,2)
        cursor('positional-append-preserves-cursor',1)
        setfl('nonblock-only-clears-append',0,2048)
        getfl('alias-append-really-cleared',1)
        add('positional-write-without-append',18,1,support.COPY+128,3,3)
        add('positional-read-after-writes',17,0,support.COPY+128,11,0)
        cursor('positional-read-preserves-cursor',1)
        add('high-fd-command-and-ignored-bits',72,HIGH|1,HIGH|4,HIGH|2048|524288|2)
        getfl('high-word-request-shared-flags',0)
        getfd('status-operation-preserves-cloexec',0);getfd('alias-cloexec-still-clear',1)
        setfl('bad-fd-does-not-publish',7,0)
        getfl('alias-after-bad-fd',1)
        add('close-original-keep-alias',3,0)
        getfl('closed-original-rejected',0);getfl('live-alias-keeps-nonblock',1)
        add('openat-independent-reused-slot',257,-100,support.COPY+32,2)
        getfl('reused-slot-starts-blocking',0);getfl('old-alias-still-nonblock',1)
        add('close-independent-slot',3,0)
        getfl('live-nonblock-before-terminal',1)
        add('terminal-with-live-nonblock-alias',60,61)
    elif variant=='b':
        add('open-alpha-nonblock',2,support.COPY+32,2|2048)
        add('duplicate-alpha',32,0)
        add('open-independent-beta-append-nonblock',2,support.COPY+64,2|1024|2048)
        getfl('independent-beta-flags',2)
        add('set-alias-cloexec',72,1,2,1)
        add('replace-last-beta-with-alpha-alias',33,1,2)
        getfl('replacement-shares-alpha-flags',2)
        getfd('replacement-clears-cloexec',2);getfd('source-cloexec-retained',1)
        add('close-first-alpha',3,0);add('close-second-alpha',3,1)
        getfl('last-alpha-alias-live',2)
        add('reuse-beta-object-without-nonblock',2,support.COPY+64,2)
        getfl('reused-beta-blocking',0)
        setfl('clear-nonblock-on-alpha-and-set-append',2,1024)
        getfl('alpha-append-only',2)
        setfl('set-beta-nonblock',0,2048)
        add('replace-last-alpha-with-beta-alias',33,0,2)
        getfl('replacement-shares-beta-nonblock',2)
        add('close-beta-source',3,0)
        getfl('beta-alias-retains-nonblock',2)
        add('reuse-alpha-without-nonblock',2,support.COPY+32,2)
        getfl('reused-alpha-no-stale-bit',0)
        setfl('closed-fd-error-preserves-live-objects',1,2048)
        getfl('alpha-after-closed-fd-error',0);getfl('beta-after-closed-fd-error',2)
        add('dup2-self-does-not-release',33,0,0)
        add('close-alpha-before-owned-open',3,0)
        add('openat-reused-alpha-nonblock',257,-100,support.COPY+32,2|2048)
        getfl('openat-nonblock-observed',0)
        add('close-last-alpha-description',3,0)
        add('reopen-alpha-again-blocking',2,support.COPY+32,2)
        getfl('second-lifetime-clears-bit',0)
        add('beta-alias-read',0,2,support.COPY+128,9)
        cursor('beta-cursor-after-read',2)
        add('beta-alias-write',1,2,support.COPY+128,3)
        cursor('beta-cursor-after-write',2)
        add('close-alpha-before-terminal',3,0)
        getfl('live-nonblock-before-terminal',2)
        add('terminal-with-live-nonblock-alias',60,73)
    else:raise ValueError(variant)
    rows[0]['rsi']=(len(rows)-1)*PAGE
    assert len(rows)<=64 and len({row['label'] for row in rows})==len(rows)
    assert support.RESULT_OFFSET+160*(len(rows)-1)<support.SCRATCH_OFFSET
    assert support.HASH_OFFSET+8*(len(rows)-1)<=support.DATA_BYTES
    assert all(set(row)=={'label',*FIELDS} for row in rows)
    return rows


def pattern(index):
    value=bytearray(bytes([(index+0x31)&255])*PAGE)
    value[30:32]=b'//';value[32:40]=b'alpha\0\0\0';value[64:72]=b'beta\0\0\0\0'
    return bytes(value)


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


def memory_reader(machine,symbols):
    row=machine['dumps']['kernel-memory'];raw=Path(row['file']['path']).read_bytes()
    assert row['address']==symbols['__kernel_start'] and len(raw)==row['bytes'] and sha(raw)==row['file']['sha256']
    def at(address,size):
        offset=address-row['address'];assert 0<=offset and offset+size<=len(raw)
        return raw[offset:offset+size]
    return at,lambda name,size:at(symbols[name],size)


def resources(machine,symbols,fixture):
    _,get=memory_reader(machine,symbols)
    low=Path(machine['dumps']['low-memory']['file']['path']).read_bytes()
    extra=Path(machine['dumps']['extra-metadata']['file']['path']).read_bytes()
    loader=pmm.parse_handoff(low,extra,get('boot_request',32),get('boot_work',16384),True)
    initial,claimed=pmm.expected_user_memory(loader,symbols)
    vm=vm_reference.VirtualMemory(initial,claimed)
    rows=fixture['program']['plan']
    assert vm.call(rows[0])==ANON
    assert all(row['nr']&0xffffffff not in (9,10,11) for row in rows[1:])
    assert vm.frames[:len(rows)-1] and all(vm.frames[:len(rows)-1])
    assert not any(vm.frames[len(rows)-1:])
    return loader,initial,claimed,vm


def frame_dumper(fixture):
    def dump(monitor,machine,symbols,output):
        loader,initial,claimed,vm=resources(machine,symbols,fixture)
        for name,address in zip(support.USER_FRAME_NAMES,claimed['physical_pages'],strict=True):
            label='allocated-user-'+name
            machine['dumps'][label]=monitor.dump(address,PAGE,Path(output)/(label+'.bin'))
        for index,address in enumerate(vm.frames[:fixture['program']['snapshot_pages']]):
            label='nonblock-buffer-'+str(index)
            machine['dumps'][label]=monitor.dump(address,PAGE,Path(output)/(label+'.bin'))
        machine['nonblock_memory_prediction']=dict(initial_frames=claimed['physical_pages'],
            snapshot_frames=vm.frames[:fixture['program']['snapshot_pages']],
            source='immutable loader records and independent allocator plus input mmap request',
            native_receipts_or_guest_PTEs_used_for_prediction=False)
    return dump


def registers(row,result,program):
    values=dict(support.raw.SEEDS,rax=result,rdi=row['rdi'],rsi=row['rsi'],rdx=row['rdx'],
        r10=row['r10'],r8=row['r8'],r9=row['r9'],rcx=program['symbols']['user_return'],r11=0x202,
        rsp=support.USER_RSP)
    return words(*(values[name] for name in support.raw.RAW_ORDER),
        support.USER_RSP,0x202,0x43,0x3b,0x3b)


def copy_hash(index,raw):
    assert len(raw)==PAGE
    value=index
    for word, in struct.iter_unpack('<Q',raw):
        value=((value<<7)|(value>>57))&MASK;value^=word
    return value


def expected_user_pages(program,linux):
    """Use actual independent Linux records; no guest bytes form expectations."""
    rows=program['plan'];observed=linux['observed']['rows']
    assert len(observed)==len(rows)-1
    raw=Path(linux['observation']['path']).read_bytes()
    image=Path(program['path']).read_bytes()
    data=bytearray(support.DATA_BYTES);data[:256]=image[PAGE:PAGE+256]
    data[256:304]=words(program['expected_hash'],support.USER_RSP,program['entry'],support.CODE+64,0,program['token'])
    data[304:336]=words(1,support.STACK+4032)+b'/bin/init\0'+bytes(6)
    returns=[];pages=[]
    for index,(row,record) in enumerate(zip(rows[:-1],observed,strict=True)):
        assert record['index']==index and record['label']==row['label']
        returned=ANON if index==0 else record['result']
        register_bytes=registers(row,returned,program)
        first=support.RESULT_OFFSET+160*index;data[first:first+160]=register_bytes
        at=record['memory_offset'];memory=raw[at:at+PAGE]
        assert len(memory)==PAGE and sha(memory)==record['memory_sha256']
        struct.pack_into('<Q',data,support.HASH_OFFSET+8*index,copy_hash(index,memory))
        returns.append(register_bytes);pages.append(memory)
    data[support.SCRATCH_OFFSET:support.SCRATCH_OFFSET+160]=returns[-1]
    struct.pack_into('<Q',data,support.COUNTER_OFFSET,len(rows)-1)
    assert data[support.DONE_OFFSET:support.DONE_OFFSET+8]==bytes(8)
    stack=bytearray(support.expected_stack(program['entry']))
    stack[support.USER_RSP-support.STACK-8:support.USER_RSP-support.STACK]=words(0x202)
    code=image[:program['code_file_bytes']].ljust(PAGE,b'\0')
    return dict(data=bytes(data),stack=bytes(stack),code=code,registers=returns,snapshots=pages)


def canonical_after_exit(fixture,linux):
    """Retain the independent original VFS model for all canonical9024 bytes.

    NONBLOCK is removed only from the three input flag positions whose
    semantics are supplied by the separately observed Linux records. The
    original append/cursor/lifecycle model is also checked against Linux.
    """
    payloads=[Path(fixture['files'][name]['payload_path']).read_bytes()
        for name in ('/vfs/alpha.bin','/vfs/beta.bin')]
    state=support.host.canonical(support.host.imported_model(*payloads))
    model=memory_reference.decode_file_state(state);arena=bytes(4192)
    observations=linux['observed']['rows'];raw=Path(linux['observation']['path']).read_bytes()
    rows=fixture['program']['plan']
    for index,row in enumerate(rows[:-1]):
        nr=row['nr']&0xffffffff
        if nr==9:continue
        projected=dict(row)
        if nr==2:projected['rsi']&=~2048
        elif nr==257:projected['rdx']&=~2048
        elif nr==72 and row['rsi']&0xffffffff==4:projected['rdx']&=~2048
        regs=dict(support.raw.SEEDS,rax=projected['nr'],rdi=projected['rdi'],rsi=projected['rsi'],
            rdx=projected['rdx'],r10=projected['r10'],r8=projected['r8'],r9=projected['r9'],
            rcx=fixture['program']['symbols']['user_return'],r11=0x202,rsp=support.USER_RSP)
        request=words(*(regs[name] for name in support.raw.SAVED_ORDER))+support.host.namespace()
        value,packet,arena,state=support.unified.model_result(model,request,pattern(index)+arena[4096:],state)
        record=observations[index];wanted=record['result']
        if nr==72 and row['rsi']&0xffffffff==3 and not wanted>>63:wanted&=~2048
        assert value==wanted,('original canonical model differs from Linux',row['label'],value,wanted)
        at=record['memory_offset']
        assert arena[:PAGE]==raw[at:at+PAGE],('complete buffer model differs from Linux',row['label'])
    value,closed=support.unified.model_range(model,0,0xffffffff,0)
    assert value==0
    state=closed.encode()+state[8992:]
    assert len(state)==9024
    for index,item in enumerate(linux['files']):
        inode=closed.inodes[index];content=bytes.fromhex(item['final_hex'])
        assert inode[1]==len(content) and bytes(inode[2][:inode[1]])==content
    return state


def semantic_witnesses(program,linux):
    rows=program['plan'];by_label={row['label']:row['signed_result'] for row in linux['observed']['rows']}
    assert by_label['live-nonblock-before-terminal']==32768|2|2048
    if program['variant']=='a':
        required={'open-nonblock-alpha':0,'bounded-file-before-append':0,'duplicate-alpha':1,
            'original-initial-flags':32768|2|2048,'alias-initial-flags':32768|2|2048,
            'alias-cloexec-independent':0,'original-cloexec-set':1,
            'nonblock-sequential-write':7,'cursor-after-write':24,'nonblock-sequential-read':9,
            'cursor-after-read':33,'shared-append-observed':32768|2|2048|1024,
            'positional-write-with-append':5,'positional-append-preserves-cursor':33,
            'alias-append-really-cleared':32768|2|2048,'positional-write-without-append':3,
            'positional-read-after-writes':11,'positional-read-preserves-cursor':33,
            'high-fd-command-and-ignored-bits':0,'high-word-request-shared-flags':32768|2|2048,
            'status-operation-preserves-cloexec':1,'alias-cloexec-still-clear':0,
            'bad-fd-does-not-publish':-9,'closed-original-rejected':-9,
            'reused-slot-starts-blocking':32768|2,'old-alias-still-nonblock':32768|2|2048}
        assert len(bytes.fromhex(linux['files'][0]['final_hex']))==69
        live=1
    else:
        required={'open-alpha-nonblock':0,'duplicate-alpha':1,
            'open-independent-beta-append-nonblock':2,'independent-beta-flags':32768|2|1024|2048,
            'replace-last-beta-with-alpha-alias':2,'replacement-shares-alpha-flags':32768|2|2048,
            'replacement-clears-cloexec':0,'source-cloexec-retained':1,
            'reused-beta-blocking':32768|2,'alpha-append-only':32768|2|1024,
            'replace-last-alpha-with-beta-alias':2,'replacement-shares-beta-nonblock':32768|2|2048,
            'beta-alias-retains-nonblock':32768|2|2048,'reused-alpha-no-stale-bit':32768|2,
            'closed-fd-error-preserves-live-objects':-9,'alpha-after-closed-fd-error':32768|2,
            'beta-after-closed-fd-error':32768|2|2048,'dup2-self-does-not-release':0,
            'openat-nonblock-observed':32768|2|2048,'second-lifetime-clears-bit':32768|2,
            'beta-alias-read':9,'beta-cursor-after-read':9,'beta-alias-write':3,'beta-cursor-after-write':12}
        live=2
    assert all(by_label[label]==value for label,value in required.items())
    fd=linux['observed']['final_descriptors']
    assert fd[live]['status_flags']==32768|2|2048 and fd[live]['descriptor_flags']==0
    assert all(row['status_flags']==row['descriptor_flags']==row['cursor']==-9 for row in fd if row['fd']!=live)
    return dict(variant=program['variant'],witnesses=len(required),expected_live_alias_before_exit=live,
        observed_live_alias=fd[live],shared_flags_and_distinct_descriptor_flags=True,
        nonblock_does_not_spuriously_enable_append=True,lifecycle_reuse_exercised=True,
        actual_file_IO_and_cursors_exercised=True,input_only_plan_rows=len(rows))
