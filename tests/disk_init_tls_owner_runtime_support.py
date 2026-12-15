#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Normal resident-init TLS requests and an independent byte model.

Expectations use the request sequence, fresh user payload, original ABI
constants and independently predicted initial physical pages. Native replies
never select expected results. No kernel provider is called in the host.
"""
from __future__ import annotations
import struct,time
from pathlib import Path
import disk_init_runtime_support as support
import disk_init_owned_stat_runtime_support as paths
import ext2_fixture_support as fixture_tools
import test_disk_init_arch_prctl_plan as arch_reference
ROOT,sha,identity,words=support.ROOT,support.sha,support.identity,support.words
MASK=(1<<64)-1
HIGH=0x13579bdf00000000
OWNER_OFFSET,OWNER_BYTES=119200,1024
FS_SELECTORS,SNAPSHOT_BYTES,GET_SPAN=8192,192,40
LEFT_GUARD,VALUE_BYTES,RIGHT_GUARD=16,8,16
ORDER=tuple(support.raw.RAW_ORDER)
CANARIES=tuple(((i+1)*0x1111<<48)|((i+1)*0x10101010) for i in range(14))
SEEDS=dict(zip(ORDER,(
    0x1111000010101010,0x2222000020202020,0x3333000030303030,
    0x4444000040404040,0x5555000050505050,0x6666000060606060,
    0x7777000070707070,0x8888000080808080,0x9999000090909090,
    0xaaaa0000a0a0a0a0,0xbbbb0000b0b0b0b0,0xcccc0000c0c0c0c0,
    0xdddd0000d0d0d0d0,0xeeee0000e0e0e0e0,0xffff0000f0f0f0f0)))
OPTIONS={0x1001:'set_gs',0x1002:'set_fs',0x1003:'get_fs',0x1004:'get_gs'}


def plan(variant):
    assert variant in ('a','b')
    row_base=13056 if variant=='a' else 13696
    fs_a,fs_b,gs_a,gs_b=(support.DATA+row_base+128*i for i in range(4))
    fs_output=support.DATA+9000 if variant=='a' else support.COPY+384
    gs_output=support.COPY+384 if variant=='a' else support.DATA+12284
    assert all(support.DATA<=value<support.DATA+support.DATA_BYTES
               for value in (fs_a,fs_b,gs_a,gs_b))
    rows=[];slot=0
    def add(label,operation=None,argument=0):
        nonlocal slot
        is_get=operation in (0x1003,0x1004)
        ordinal=len(rows)
        high=HIGH if variant=='b' and operation is not None and ordinal%3==0 else 0
        row=dict(label=label,nr=(158|high) if operation is not None else 39,
                 rdi=(operation|high) if operation is not None else 0,
                 rsi=argument,rdx=0,r10=0,r8=0,r9=0,
                 action=(GET_SPAN|(GET_SPAN<<16)|(slot<<24)) if is_get else 0,
                 fill_count=GET_SPAN if is_get else 0,
                 snapshot_count=GET_SPAN if is_get else 0,
                 snapshot_slot=slot if is_get else 0,
                 expected_result=0 if operation is not None else 1,
                 operation=OPTIONS.get(operation,'legacy_getpid'))
        if is_get:slot+=1
        rows.append(row)
    add('initial-legacy-getpid')
    add('initial-fs',0x1003,fs_output)
    add('initial-gs',0x1004,gs_output)
    add('set-fs-owned-a',0x1002,fs_a)
    add('get-fs-owned-a',0x1003,fs_output)
    add('clear-initial-user-gs-selector-and-set',0x1001,gs_a)
    add('get-gs-owned-a',0x1004,gs_output)
    add('legacy-getpid-with-nonzero-user-gs')
    add('set-gs-same-value',0x1001,gs_a)
    add('get-gs-same-allocation',0x1004,gs_output)
    add('set-fs-owned-b-preserves-gs',0x1002,fs_b)
    add('get-fs-owned-b',0x1003,fs_output)
    add('clear-user-gs-base',0x1001,0)
    add('get-zero-user-gs-base',0x1004,gs_output)
    add('set-final-nonzero-user-gs',0x1001,gs_b)
    add('get-final-user-gs',0x1004,gs_output)
    add('clear-user-fs-base',0x1002,0)
    add('get-zero-user-fs-base',0x1003,fs_output)
    add('restore-final-user-fs',0x1002,fs_a)
    add('get-final-user-fs',0x1003,fs_output)
    add('final-legacy-getpid')
    assert len(rows)==21 and slot==10
    assert support.RESULT_OFFSET+len(rows)*160<FS_SELECTORS
    assert FS_SELECTORS+len(rows)*8<9000-LEFT_GUARD
    assert slot*SNAPSHOT_BYTES<3500
    for row in rows:
        assert all(0<=row[key]<=MASK for key in ('nr','rdi','rsi','rdx','r10','r8','r9','action'))
        if row['snapshot_count']:
            address=row['rsi']
            assert ((support.DATA+LEFT_GUARD<=address<=support.DATA+support.DATA_BYTES-VALUE_BYTES-RIGHT_GUARD)
                    or (support.COPY+LEFT_GUARD<=address<=support.COPY+4096-VALUE_BYTES-RIGHT_GUARD))
    return rows


def user_program(output,frozen,variant):
    """Reuse normal allocation/ELF transport; no kernel test control is added."""
    output=Path(output)
    base=paths.user_program(output,frozen,variant,rows=plan(variant))
    source=Path(base['source']['path']).read_text()
    selector_setup='    movw $0x3b,%ax\n    movw %ax,%gs\n'
    assert source.count(selector_setup)==1
    source=source.replace(selector_setup,'tls_selectors_begin:\n    movw $0x3b,%ax\n    movw %ax,%fs\n    movw %ax,%gs\ntls_selectors_ready:\n')
    marker='user_loop:\n'
    assert source.count(marker)==1
    source=source.replace(marker,marker+'''    movl $262144,%ecx
.Ltls_user_delay:
    pause
    loop .Ltls_user_delay
''')
    marker='    movq %rax,USER_SCRATCH+152\n'
    assert source.count(marker)==1
    source=source.replace(marker,marker+'''    movq USER_COUNTER,%rcx
    xorl %eax,%eax
    movw %fs,%ax
    movq %rax,USER_DATA+8192(,%rcx,8)
''')
    seeds=dict(zip(ORDER,CANARIES+(base['token'],)))
    prepare='    movq $%d,%%rsp\n    pushq $0x202\n    popfq\n'%support.USER_RSP
    prepare+=''.join('    movabsq $%d,%%%s\n'%(seeds[name],name) for name in ORDER)
    assert source.count('user_pause:\n')==1
    source=source.replace('user_pause:\n',prepare+'user_pause:\n')
    source_path,obj,linked=(output/name for name in ('tls-user.S','tls-user.o','tls-user.elf'))
    source_path.write_text(source);commands=[]
    fixture_tools.command(output,'assemble-tls-user',
        ['as','--64','-I',output,'-o',obj,source_path],commands)
    fixture_tools.command(output,'link-tls-user',
        ['ld','-nostdlib','-z','noexecstack','-Ttext='+hex(base['entry']),
         '--entry=_start','-o',linked,obj],commands)
    fixture_tools.command(output,'disassemble-tls-user',['objdump','-dr',linked],commands)
    parsed=support.elf(linked.read_bytes())
    code=parsed['sections']['.text']['data']
    symbol_names=tuple(base['symbols'])+('tls_selectors_begin','tls_selectors_ready')
    symbols={name:parsed['symbols'][name]['value'] for name in symbol_names}
    assert symbols['_start']==symbols['user_page']==base['entry']
    assert symbols['user_return']==symbols['user_syscall']+2
    assert base['entry']<=symbols['tls_selectors_begin']<symbols['tls_selectors_ready']<symbols['user_syscall']
    assert code[symbols['user_syscall']-base['entry']:symbols['user_return']-base['entry']]==b'\x0f\x05'
    assert base['entry_offset']+len(code)<=4096
    image=bytearray(Path(base['path']).read_bytes())
    image[base['entry_offset']:4096]=bytes(4096-base['entry_offset'])
    image[base['entry_offset']:base['entry_offset']+len(code)]=code
    struct.pack_into('<Q',image,64+32,base['entry_offset']+len(code))
    assert support.disk.elf_oracle.reference(bytes(image))==0
    target=output/'tls-init.elf';target.write_bytes(image)
    result=dict(base,path=str(target),bytes=len(image),sha256=sha(image),symbols=symbols,
        source=identity(source_path),object=identity(obj),linked=identity(linked),
        code_sha256=sha(code),code_bytes=len(code),code_file_bytes=base['entry_offset']+len(code),
        original_program_record=identity(output/'program.json'),
        original_source=identity(base['source']['path']),
        timer_idle_registers=seeds,timer_idle_flags=0x202,user_delay_iterations=262144,
        initial_visible_fs_selector=0x3b,initial_visible_gs_selector=0x3b,
        initial_fs_base=0,initial_gs_base=0,
        selector_initialization_boundary='tls_selectors_ready',
        inherited_selectors_before_explicit_initialization_qualified=False,
        fs_selector_observation_offset=FS_SELECTORS,
        commands=base['commands']+commands,
        completion='User-owned persistent loop; QMP only reads/stops/resumes/quits',
        generated_after_runtime_and_observer_freeze=time.monotonic_ns()>frozen)
    support.write_json(output/'tls-program.json',result)
    return result


def initial_copy_plan(address,physical_pages):
    """Independent initial-map interval model; no anonymous/heap qualification."""
    assert len(physical_pages)==6 and len(set(physical_pages))==6
    assert all(value>0 and value%4096==0 for value in physical_pages)
    assert support.DATA<=address<address+8<=support.DATA+support.DATA_BYTES
    slots={0:1,2:0,4:2,5:3,6:4,7:5}
    segments=[];done=0
    while done<8:
        current=address+done;page=current//4096*4096
        slot=(page-support.CODE)//4096
        assert slot in (4,5,6,7)
        index=slots[slot];physical=physical_pages[index]
        amount=min(8-done,4096-(current-page))
        segments.append((page,physical,current-page,amount,done,0,index,physical|(1<<63)|7))
        done+=amount
    assert len(segments) in (1,2)
    result=words(int.from_bytes(b'HKUCP001','little'),1,1,address,8,8,len(segments),1)
    result+=b''.join(words(*row) for row in segments)
    return result+bytes(192-len(result))


def model(program,symbols,physical_pages):
    """Return complete expected roots, owner and results without native calls."""
    rows=plan(program['variant'])
    assert rows==program['plan'] and len(rows)==program['actual_syscall_goal']
    payload=Path(program['path']).read_bytes()
    assert sha(payload)==program['sha256'] and len(payload)==program['bytes']
    data=bytearray(support.DATA_BYTES);data[:256]=payload[4096:4352]
    stack=bytearray(support.expected_stack(program['entry']))
    copy=bytearray(4096);owner=bytearray(OWNER_BYTES)
    def put(root,at,*values):
        raw=words(*values);assert 0<=at and at+len(raw)<=len(root)
        root[at:at+len(raw)]=raw
    def locate(address,size):
        for base,root in ((support.DATA,data),(support.STACK,stack),(support.COPY,copy)):
            if base<=address and address+size<=base+len(root):
                return root,address-base
        raise AssertionError(('request escaped fully owned normal roots',address,size))
    def write(address,value):
        root,at=locate(address,len(value));root[at:at+len(value)]=value
    def read(address,size):
        root,at=locate(address,size);return bytes(root[at:at+size])
    digest=program['nonce']
    for value, in struct.iter_unpack('<Q',data[:256]):
        digest=((digest<<7)|(digest>>57))&MASK;digest^=value
    digest^=program['entry']
    assert digest==program['expected_hash']
    put(data,256,digest,support.USER_RSP,program['entry'],support.CODE+64,0,program['token'],
        1,support.STACK+4032)
    data[320:330]=b'/bin/init\0'
    tuple_now=[0,0,0x3b,0x3b]
    active=symbols['gs_descriptor']
    put(owner,0,int.from_bytes(b'HKTLS001','little'),1,1,1,1,1)
    put(owner,80,*tuple_now,*tuple_now)
    put(owner,808,active)
    serial=0;observations=[];allowed_tuples={tuple(tuple_now)}
    copy_stage_prefix=bytes(8);owned_transports=[];set_rows=[];get_rows=[]
    for index,row in enumerate(rows):
        fill_word=((index+0x31)*0x0101010101010101)&MASK
        copy[:]=words(fill_word)*512
        copy[32:40]=b'alpha\0\0\0';copy[64:72]=b'beta\0\0\0\0';copy[30:32]=b'//'
        if row['fill_count']:
            write(row['rsi']-LEFT_GUARD,bytes((index*17+0x35+29*j)&255 for j in range(GET_SPAN)))
        regs=dict(SEEDS,rax=row['nr'],rdi=row['rdi'],rsi=row['rsi'],rdx=row['rdx'],
                  r10=row['r10'],r8=row['r8'],r9=row['r9'],rcx=program['symbols']['user_return'],
                  r11=0x202,rsp=support.USER_RSP)
        before=words(*(regs[name] for name in ORDER),program['symbols']['user_return'],
                     0x43,0x202,support.USER_RSP,0x3b)
        put(owner,776,row['nr'],program['symbols']['user_return'],1,support.USER_RSP)
        put(owner,824,row['rdi'],row['rsi'],0x202)
        operation=row['rdi']&0xffffffff
        if row['nr']&0xffffffff==158:
            assert operation in OPTIONS
            serial+=1
            put(owner,48,serial,1,row['rdi'],row['rsi'])
            put(owner,80,*tuple_now)
            put(owner,464,serial,1,1,1)
            put(owner,768,2);put(owner,816,0)
            canonical=arch_reference.expected_plan(words(row['rdi'],row['rsi']),words(*tuple_now))
            assert len(canonical)==160
            fields=struct.unpack('<20Q',canonical)
            assert fields[3]==0 and fields[4:6]==(row['rdi'],row['rsi'])
            owner[144:304]=canonical
            original_tuple=tuple(tuple_now)
            if operation in (0x1001,0x1002):
                which=0 if operation==0x1002 else 1
                tuple_now[which]=row['rsi'];tuple_now[which+2]=0
                assert tuple(tuple_now)==fields[10:14]
                receipt=words(1,2,operation,0xc0000100 if which==0 else 0xc0000102,
                              row['rsi'],*original_tuple,active,*tuple_now,active,0)
                assert len(receipt)==128
                owner[304:432]=receipt
                set_rows.append(dict(index=index,option=operation,before=list(original_tuple),
                                     after=list(tuple_now),receipt_sha256=sha(receipt)))
            else:
                value=tuple_now[0 if operation==0x1003 else 1]
                assert fields[14:17]==(row['rsi'],value,8)
                write(row['rsi'],words(value))
                is_legacy=support.COPY<=row['rsi']<=support.COPY+4096-8
                if not is_legacy:
                    q=words(int.from_bytes(b'HKUCQ001','little'),1,1,row['rsi'],8,0,0,0)
                    plan_bytes=initial_copy_plan(row['rsi'],physical_pages)
                    owner[512:576]=q;owner[576:768]=plan_bytes
                    copy_stage_prefix=words(value)
                    owned_transports.append(dict(index=index,request_hex=q.hex(),
                        plan_hex=plan_bytes.hex(),segments=struct.unpack_from('<Q',plan_bytes,48)[0]))
                get_rows.append(dict(index=index,option=operation,address=row['rsi'],value=value,
                    route='legacy-borrow' if is_legacy else 'original-initial-owner-plan-and-transfer',
                    snapshot_slot=row['snapshot_slot']))
            put(owner,112,*tuple_now);put(owner,56,3);put(owner,496,serial,0)
            result=0
        else:
            assert row['nr']==39 and row['operation']=='legacy_getpid'
            result=1
        put(owner,768,0)
        allowed_tuples.add(tuple(tuple_now))
        returned=dict(regs,rax=result)
        saved=words(*(regs[name] for name in support.raw.SAVED_ORDER))
        raw_after=before[:112]+words(result)+before[120:]
        record=words(*(returned[name] for name in ORDER),support.USER_RSP,0x202,0x43,0x3b,tuple_now[3])
        assert len(record)==160
        put(data,FS_SELECTORS+index*8,tuple_now[2])
        data[support.RESULT_OFFSET+index*160:support.RESULT_OFFSET+(index+1)*160]=record
        data[support.SCRATCH_OFFSET:support.SCRATCH_OFFSET+160]=record
        if row['snapshot_count']:
            observed=read(row['rsi']-LEFT_GUARD,GET_SPAN)
            at=row['snapshot_slot']*SNAPSHOT_BYTES
            stack[at:at+GET_SPAN]=observed
        else:observed=b''
        digest=index
        for value, in struct.iter_unpack('<Q',copy):
            digest=((digest<<7)|(digest>>57))&MASK;digest^=value
        put(data,support.HASH_OFFSET+index*8,digest)
        put(data,support.COUNTER_OFFSET,index+1)
        observations.append(dict(index=index,label=row['label'],request=row,result=result,
            raw_before=before.hex(),raw_after=raw_after.hex(),saved=saved.hex(),
            returned160=record.hex(),fs_selector=tuple_now[2],gs_selector=tuple_now[3],
            tuple_after=list(tuple_now),get_snapshot40=observed.hex(),copy_hash=digest,
            expected_owner1024=bytes(owner).hex(),expected_owner_sha256=sha(owner)))
    put(data,support.DONE_OFFSET,program['token'])
    # User PUSH/POP of ordinary RFLAGS leaves this one allocated stack word.
    put(stack,support.USER_RSP-support.STACK-8,0x202)
    assert serial==sum((row['nr']&0xffffffff)==158 for row in rows)
    assert len(set_rows)+len(get_rows)==serial and len(owned_transports)==5
    assert struct.unpack_from('<3Q',owner,24)==(1,1,1)
    assert struct.unpack_from('<2Q',owner,48)==(serial,3)
    assert struct.unpack_from('<Q',owner,496)[0]==serial
    assert tuple_now[1]!=0 and tuple_now[2:]==[0,0]
    return dict(data=bytes(data),stack=bytes(stack),copy=bytes(copy),owner=bytes(owner),
        observations=observations,tuple_after=tuple_now,allowed_hardware_tuples=[list(value) for value in sorted(allowed_tuples)],
        current_serial=serial,set_rows=set_rows,get_rows=get_rows,
        admitted_original_usercopy_paths=owned_transports,last_staged_value=copy_stage_prefix,
        syscall_calls=len(rows),handled_tls_calls=serial,legacy_getpid_calls=len(rows)-serial,
        set_calls=len(set_rows),get_calls=len(get_rows),expected_from_native_replies=False,
        general_task_registry_or_scheduler_authority=False,successful_exec_qualified=False)
