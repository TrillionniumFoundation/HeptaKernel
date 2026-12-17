#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Full FIONBIO disk histories with independent Linux and original VFS models."""
from __future__ import annotations
import ast,copy,struct,time
from pathlib import Path
import disk_init_runtime_support as support
import disk_init_nonblock_runtime_support as base
import disk_init_owned_stat_runtime_support as stat
import disk_init_usercopy_runtime_support as memory_reference
import ext2_fixture_support as fixtures
ROOT,sha,identity,words=support.ROOT,support.sha,support.identity,support.words
PAGE,ANON,MASK,HIGH=base.PAGE,base.ANON,base.MASK,base.HIGH
FIELDS=base.FIELDS
FIONBIO,INT_COPY,INT_DATA=0x5421,support.COPY+128,support.DATA+support.DATA_BYTES-4
VARIANTS=('shared','legacy','owned','lifetime')
memory_reader,resources,frame_dumper=base.memory_reader,base.resources,base.frame_dumper
registers,copy_hash=base.registers,base.copy_hash


def source_roots():
    """Keep the frozen runtime and newly authored tests at their real roots."""
    return dict(runtime=Path(base.ROOT).resolve(),
        additional_tests=Path(__file__).resolve().parents[1])


def source_paths():
    """Freeze the two explicit source roots without rebasing original files."""
    roots=source_roots();runtime_root=roots['runtime'];test_root=roots['additional_tests']
    assert Path(base.__file__).resolve()==runtime_root/'tests/disk_init_nonblock_runtime_support.py'
    assert Path(support.__file__).resolve()==runtime_root/'tests/disk_init_runtime_support.py'
    seeds={Path(path).resolve() for path in base.source_paths()}
    assert all(path.is_relative_to(runtime_root) for path in seeds)
    seeds|={Path(__file__).resolve(),test_root/'tests/test_disk_init_fionbio_runtime.py',
        test_root/'tests/linux_fionbio_runtime_reference.py',
        test_root/'tests/linux_fionbio_pinned_reference.py',
        test_root/'tests/linux_reference/fionbio_runtime_init.c',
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
                        if candidate.is_file():
                            candidate=candidate.resolve()
                            assert any(candidate.is_relative_to(root) for root in allowed)
                            if candidate not in seen:seen.add(candidate);pending.append(candidate)
    return sorted(seen)


def plan(variant):
    """Every word is a syscall argument or an input int; no expected answers."""
    rows=[]
    def add(label,nr,rdi=0,rsi=0,rdx=0,r10=0,r8=0,r9=0,*,action=0):
        assert type(action) is int and 0<=action<=0xffffffff
        rows.append(dict(label=label,nr=nr&MASK,rdi=rdi&MASK,rsi=rsi&MASK,
            rdx=rdx&MASK,r10=r10&MASK,r8=r8&MASK,r9=r9&MASK,action=action))
    def fl(label,fd):add(label,72,fd,3)
    def fd(label,number):add(label,72,number,1)
    def fio(label,number,pointer=INT_COPY,value=0,*,high=False):
        add(label,16,(HIGH|number) if high else number,
            (HIGH|FIONBIO) if high else FIONBIO,pointer,action=value)
    add('allocate-full-buffer-observations',9,0,0,3,0x22,MASK)
    if variant=='shared':
        add('open-append-alpha',2,support.COPY+32,2|1024)
        add('bounded-file-before-append',77,0,64)
        add('duplicate-alpha',32,0)
        add('original-cloexec',72,0,2,1)
        add('position-shared-cursor',8,0,17)
        fio('enable-via-original',0,value=1)
        fl('original-nonblock-append',0);fl('alias-nonblock-append',1)
        fd('original-cloexec-retained',0);fd('alias-cloexec-independent',1)
        add('append-write-via-alias',1,1,support.COPY+128,7)
        add('shared-cursor-after-append',8,0,0,1)
        fio('clear-via-alias',1)
        fl('original-append-retained',0)
        add('ioctl-keeps-shared-cursor',8,1,0,1)
        fio('negative-int-enables',1,value=0xffffffff)
        fl('negative-int-observed',0)
        add('setfl-clears-append-only',72,1,4,2048)
        fl('setfl-nonblock-only',0)
        fio('high-fd-command-int-min',1,value=0x80000000,high=True)
        fl('high-words-observed',1)
        fio('high-fd-command-clear',0,high=True)
        fl('high-words-clear-observed',1)
        fio('bad-fd-before-null-pointer',7,pointer=0)
        fl('bad-fd-preserves-flags',1)
        fio('reenable-before-close',0,value=7)
        add('close-original-keep-alias',3,0)
        fl('live-nonblock-before-terminal',1)
        add('terminal-with-live-alias',60,81)
    elif variant=='legacy':
        add('open-alpha',2,support.COPY+32,2)
        add('duplicate-alpha',32,0)
        fio('enable-before-readonly',0,value=1)
        fio('readonly-second-page-zero',1,pointer=support.COPY+PAGE)
        fl('readonly-second-clears',0)
        fio('enable-before-last-int',0,value=1)
        fio('last-complete-readonly-int',1,pointer=support.COPY+2*PAGE-4)
        fl('last-complete-int-clears',0)
        for offset in (PAGE-3,PAGE-2,PAGE-1):
            fio('clear-before-cross-'+str(offset),0)
            fio('cross-page-read-'+str(offset),1,pointer=support.COPY+offset)
            fl('cross-page-enables-'+str(offset),0)
        for count in (3,2,1):
            fio('fault-prefix-'+str(count),0,pointer=support.COPY+2*PAGE-count)
            fl('fault-prefix-keeps-flags-'+str(count),1)
        fio('null-pointer',0,pointer=0)
        fio('unmapped-legacy-end',0,pointer=support.COPY+2*PAGE)
        fio('noncanonical-pointer',0,pointer=0x8000000000000000)
        fio('high-word-pointer-not-truncated',0,pointer=HIGH|INT_COPY)
        fio('negative-fd-before-pointer',MASK,pointer=0)
        fl('live-nonblock-before-terminal',1)
        add('terminal-with-live-alias',60,83)
    elif variant=='owned':
        add('open-alpha',2,support.COPY+32,2)
        add('duplicate-alpha',32,0)
        fio('owned-last-int-enables',1,pointer=INT_DATA,value=1)
        fl('owned-enable-shared',0)
        fio('owned-last-int-clears',0,pointer=INT_DATA)
        fl('owned-clear-shared',1)
        fio('readonly-code-magic-enables',0,pointer=support.CODE)
        fl('readonly-code-enables',1)
        fio('readonly-code-zero-clears',1,pointer=support.CODE+8)
        fl('readonly-code-clears',0)
        fio('owned-int-min-enables',0,pointer=INT_DATA,value=0x80000000)
        for count in (3,2,1):
            fio('owned-fault-prefix-'+str(count),1,pointer=support.DATA+support.DATA_BYTES-count)
            fl('owned-fault-keeps-flags-'+str(count),0)
        fio('owned-unmapped-end',0,pointer=support.DATA+support.DATA_BYTES)
        fio('owned-hole',1,pointer=support.CODE+0x3000)
        fio('high-owned-pointer-not-truncated',0,pointer=HIGH|INT_DATA)
        fio('bad-fd-before-owned-fault',7,pointer=support.DATA+support.DATA_BYTES)
        fd('owned-read-preserves-cloexec',0)
        add('owned-read-preserves-cursor',8,0,0,1)
        fl('live-nonblock-before-terminal',1)
        add('terminal-with-live-alias',60,85,action=0xdeadbeef)
    elif variant=='lifetime':
        add('open-alpha',2,support.COPY+32,2)
        fio('enable-alpha-first-lifetime',0,value=1)
        add('duplicate-alpha',32,0)
        add('open-independent-beta',2,support.COPY+64,2)
        fl('beta-starts-blocking',2)
        add('alias-cloexec',72,1,2,1)
        add('replace-beta-with-alpha-alias',33,1,2)
        fl('replacement-shares-alpha',2);fd('replacement-clears-cloexec',2)
        fio('clear-replacement',2)
        fl('original-cleared-via-replacement',0)
        fio('reenable-alpha-alias',1,value=1)
        add('close-original-alpha',3,0);add('close-first-alias',3,1)
        add('reopen-beta-object-blocking',2,support.COPY+64,2)
        fl('reused-beta-no-stale-bit',0);fl('last-alpha-alias-live',2)
        fio('enable-beta-new-lifetime',0,value=0xffffffff)
        add('close-last-alpha-alias',3,2)
        add('reopen-alpha-object-blocking',2,support.COPY+32,2)
        fl('reused-alpha-no-stale-bit',1)
        fio('closed-slot-before-null',2,pointer=0)
        fl('bad-slot-keeps-beta',0);fl('bad-slot-keeps-alpha',1)
        add('beta-sequential-read',0,0,support.COPY+128,9)
        add('beta-cursor-after-read',8,0,0,1)
        fio('clear-beta-preserves-cursor',0)
        add('beta-cursor-after-ioctl',8,0,0,1)
        fio('reenable-beta-for-terminal',0,value=1)
        add('close-independent-alpha',3,1)
        fl('live-nonblock-before-terminal',0)
        add('terminal-with-live-description',60,87)
    else:raise ValueError(variant)
    rows[0]['rsi']=(len(rows)-1)*PAGE
    assert 2<len(rows)<=40 and len({row['label'] for row in rows})==len(rows)
    assert support.RESULT_OFFSET+160*(len(rows)-1)<support.SCRATCH_OFFSET
    assert support.HASH_OFFSET+8*(len(rows)-1)<=support.DATA_BYTES-4
    assert all(set(row)=={'label',*FIELDS} and 0<=row['action']<=0xffffffff for row in rows)
    assert rows[-1]['nr']==60 and 0<rows[-1]['rdi']<126
    return rows


def pattern(index,action):
    value=bytearray(base.pattern(index))
    struct.pack_into('<I',value,128,action)
    return bytes(value)


def user_program(output,frozen,variant):
    """Retain raw register capture; author only integer input and full-page copies."""
    rows=plan(variant);output=Path(output)
    result=stat.user_program(output,frozen,variant,rows=rows)
    original=copy.deepcopy(result)
    source=Path(result['source']['path']).read_text()
    original_source=source
    input_begin='    movq 56(%rbx),%rcx\n    andq $65535,%rcx\n'
    input_end='.Lpath_filled:\n'
    assert source.count(input_begin)==source.count(input_end)==1
    input_first,input_last=source.index(input_begin),source.index(input_end)
    assert input_first<input_last
    input_replacement='''    movl 56(%rbx),%eax
    movl %eax,COPY_BASE+128
    movl %eax,USER_DATA+16380
'''
    source=source[:input_first]+input_replacement+source[input_last:]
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
            replacement_sha256=sha(replacement.encode()),only_snapshot_copier_replaced=False,
            integer_input_locations=[INT_COPY,INT_DATA],integer_input_bytes=4,
            original_input_start=input_first,original_input_end=input_last,
            original_input_fragment_sha256=sha(original_source[input_first:input_last].encode()),
            integer_input_replacement_sha256=sha(input_replacement.encode()),
            original_register_capture_preserved=True,syscall_plan_contains_expected_answers=False),
        created_monotonic_ns=time.monotonic_ns(),
        completion='actual syscall60 with a live FIONBIO-modified description; external read-only QMP observation')
    support.write_json(output/'program.json',result)
    return result


def expected_user_pages(program,linux):
    result=base.expected_user_pages(program,linux)
    data=bytearray(result['data'])
    terminal_int=struct.pack('<I',program['plan'][-1]['action'])
    data[-4:]=terminal_int
    raw=Path(linux['observation']['path']).read_bytes()
    first=linux['observed']['terminal_memory_offset']
    assert raw[first+PAGE:first+2*PAGE]==bytes(PAGE)
    assert raw[first+2*PAGE:first+3*PAGE]==result['code']
    assert raw[first+3*PAGE:first+3*PAGE+4]==terminal_int
    assert raw[first+3*PAGE+4:]==b'FIOEND01'
    result['data']=bytes(data)
    result['terminal_owned_int']=terminal_int
    return result


def canonical_after_exit(fixture,linux):
    """Replay original VFS state; FIONBIO changes no canonical file/OFD bytes."""
    payloads=[Path(fixture['files'][name]['payload_path']).read_bytes()
        for name in ('/vfs/alpha.bin','/vfs/beta.bin')]
    state=support.host.canonical(support.host.imported_model(*payloads))
    model=memory_reference.decode_file_state(state);arena=bytes(4192)
    observations=linux['observed']['rows'];raw=Path(linux['observation']['path']).read_bytes()
    rows=fixture['program']['plan']
    for index,row in enumerate(rows[:-1]):
        nr=row['nr']&0xffffffff
        if nr==9:continue
        before=pattern(index,row['action'])
        record=observations[index]
        at=record['memory_offset']
        if nr==16:
            assert row['rsi']&0xffffffff==FIONBIO
            assert raw[at:at+PAGE]==before,('ioctl modified input copy page',row['label'])
            arena=before+arena[PAGE:]
            continue
        projected=dict(row)
        if nr==2:projected['rsi']&=~2048
        elif nr==257:projected['rdx']&=~2048
        elif nr==72 and row['rsi']&0xffffffff==4:projected['rdx']&=~2048
        regs=dict(support.raw.SEEDS,rax=projected['nr'],rdi=projected['rdi'],rsi=projected['rsi'],
            rdx=projected['rdx'],r10=projected['r10'],r8=projected['r8'],r9=projected['r9'],
            rcx=fixture['program']['symbols']['user_return'],r11=0x202,rsp=support.USER_RSP)
        request=words(*(regs[name] for name in support.raw.SAVED_ORDER))+support.host.namespace()
        value,packet,arena,state=support.unified.model_result(model,request,before+arena[PAGE:],state)
        wanted=record['result']
        if nr==72 and row['rsi']&0xffffffff==3 and not wanted>>63:wanted&=~2048
        assert value==wanted,('original canonical model differs from Linux',row['label'],value,wanted)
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
    rows=program['plan'];variant=program['variant']
    assert rows==plan(variant)
    observed=linux['observed']['rows']
    assert len(observed)==len(rows)-1
    by_label={row['label']:row['signed_result'] for row in observed}
    blocking,nonblock,append=32768|2,32768|2|2048,32768|2|1024
    bad_fd={'bad-fd-before-null-pointer','negative-fd-before-pointer',
        'bad-fd-before-owned-fault','closed-slot-before-null'}
    bad_pointer={'null-pointer','unmapped-legacy-end','noncanonical-pointer',
        'high-word-pointer-not-truncated','owned-unmapped-end','owned-hole',
        'high-owned-pointer-not-truncated',
        *('fault-prefix-'+str(n) for n in (1,2,3)),
        *('owned-fault-prefix-'+str(n) for n in (1,2,3))}
    ioctl_results={}
    for row in rows:
        if row['nr']&0xffffffff==16:
            label=row['label']
            wanted=-9 if label in bad_fd else -14 if label in bad_pointer else 0
            assert by_label[label]==wanted,('actual Linux ioctl semantics',label,by_label[label],wanted)
            ioctl_results[label]=wanted
    required={'live-nonblock-before-terminal':nonblock}
    if variant=='shared':
        required.update({
            'open-append-alpha':0,'bounded-file-before-append':0,'duplicate-alpha':1,
            'original-nonblock-append':append|2048,'alias-nonblock-append':append|2048,
            'original-cloexec-retained':1,'alias-cloexec-independent':0,
            'position-shared-cursor':17,'append-write-via-alias':7,
            'shared-cursor-after-append':71,'original-append-retained':append,
            'ioctl-keeps-shared-cursor':71,'negative-int-observed':append|2048,
            'setfl-nonblock-only':nonblock,'high-words-observed':nonblock,
            'high-words-clear-observed':blocking,'bad-fd-preserves-flags':blocking})
    elif variant=='legacy':
        required.update({'open-alpha':0,'duplicate-alpha':1,
            'readonly-second-clears':blocking,'last-complete-int-clears':blocking})
        required.update({'cross-page-enables-'+str(offset):nonblock for offset in (PAGE-3,PAGE-2,PAGE-1)})
        required.update({'fault-prefix-keeps-flags-'+str(n):nonblock for n in (1,2,3)})
    elif variant=='owned':
        required.update({'open-alpha':0,'duplicate-alpha':1,
            'owned-enable-shared':nonblock,'owned-clear-shared':blocking,
            'readonly-code-enables':nonblock,'readonly-code-clears':blocking,
            'owned-read-preserves-cloexec':0,'owned-read-preserves-cursor':0})
        required.update({'owned-fault-keeps-flags-'+str(n):nonblock for n in (1,2,3)})
    elif variant=='lifetime':
        required.update({'open-alpha':0,'duplicate-alpha':1,'open-independent-beta':2,
            'beta-starts-blocking':blocking,'replace-beta-with-alpha-alias':2,
            'replacement-shares-alpha':nonblock,'replacement-clears-cloexec':0,
            'original-cleared-via-replacement':blocking,'reopen-beta-object-blocking':0,
            'reused-beta-no-stale-bit':blocking,'last-alpha-alias-live':nonblock,
            'reopen-alpha-object-blocking':1,'reused-alpha-no-stale-bit':blocking,
            'bad-slot-keeps-beta':nonblock,'bad-slot-keeps-alpha':blocking,
            'beta-sequential-read':9,'beta-cursor-after-read':9,'beta-cursor-after-ioctl':9})
    else:raise ValueError(variant)
    for label,wanted in required.items():
        assert by_label[label]==wanted,('actual Linux state semantics',label,by_label[label],wanted)
    terminal=linux['observed']['final_descriptors']
    live=[item for item in terminal if item['status_flags']>=0]
    assert live and all(item['status_flags']==nonblock for item in live)
    assert len(live)==(2 if variant in ('legacy','owned') else 1)
    return dict(status='OBSERVED',variant=variant,ioctl_calls=len(ioctl_results),
        ioctl_results=ioctl_results,required_state_observations=required,
        terminal_live_descriptions=live,full64_pointer_arguments_preserved=True,
        ioctl_fd_and_command_use_low32=True,int_argument_bytes=4,
        actual_Linux_observations=True,expected_answers_in_syscall_inputs=False,
        full_linux_acceptance='HOLD')


