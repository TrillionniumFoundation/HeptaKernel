#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Whole external-root observations for the resident native VFS bridge.

The prior qualified stimulus, independent file model and paging decoder remain
unchanged. Only one native bridge call and its complete before/after roots are
observed; internal packet/staging/dispatch call counts are not measured here.
"""
from __future__ import annotations
from pathlib import Path
import struct
import ext2_vfs_syscall_guest_support as previous

ROOT=previous.ROOT
FIXTURE=Path(__file__).resolve().parent/'fixtures/x86_ext2_vfs_bridge.S'
LINKER=previous.LINKER
USER_CODE,USER_RESULTS,USER_STACK_TOP=previous.USER_CODE,previous.USER_RESULTS,previous.USER_STACK_TOP
USER_BASE,USER_BYTES,STATE_BYTES=previous.USER_BASE,previous.USER_BYTES,previous.STATE_BYTES
IMAGE_BASE,IMAGE_BYTES,SECTORS=previous.IMAGE_BASE,previous.IMAGE_BYTES,previous.SECTORS
DMA_BASE,DMA_BYTES,CTX_BASE,CTX_BYTES=previous.DMA_BASE,previous.DMA_BYTES,previous.CTX_BASE,previous.CTX_BYTES
HIGH,MASK,NX=previous.HIGH,previous.MASK,previous.NX
GUARD,CALLEE=previous.GUARD,previous.CALLEE
sha,identity,elf,write_json=previous.sha,previous.identity,previous.elf,previous.write_json
words,guarded,page_tables=previous.words,previous.guarded,previous.page_tables
host,raw,block,unified=previous.host,previous.raw,previous.block,previous.unified
stimulus,prepare_inputs,import_packet=previous.stimulus,previous.prepare_inputs,previous.import_packet
BRIDGE_BYTES,STATE_OFFSET=13536,4512
NEIGHBOUR=GUARD+b'\x6d'*4064
CALL_FIELDS=(('context',512),('raw_before',160),('raw_after',160),('saved',192),
             ('bridge_before',13536),('bridge_after',13600),('user_before',4096),('user',8256))


def initial_context(state):
    assert len(state)==STATE_BYTES
    result=host.namespace()+b'\xdd'*224+b'\xa5'*4192+state
    assert len(result)==BRIDGE_BYTES
    return result


def expected_calls(fixture,symbols):
    rows=previous.expected_calls(fixture,symbols)
    context=initial_context(rows[0]['state_before'])
    for row in rows:
        assert context[STATE_OFFSET:]==row['state_before']
        row['bridge_before']=context
        context=host.namespace()+row['packet']+row['arena']+row['state']
        assert len(context)==BRIDGE_BYTES
        row['bridge_after']=context
    return rows


def physical_binding(linked):
    parsed = elf(Path(linked).read_bytes())
    symbols = {n: r['value'] for n,r in parsed['symbols'].items()}
    external = [('load-'+str(i),s['physical'],s['memory_bytes']) for i,s in enumerate(parsed['segments']) if s['type']==1]
    external += [('dma-with-guards',DMA_BASE-32,DMA_BYTES+64),
                 ('context-with-guards',CTX_BASE-32,CTX_BYTES+64),
                 ('snapshot-with-guards',IMAGE_BASE-32,IMAGE_BYTES+64)]
    ordered = sorted(external,key=lambda r:r[1])
    assert all(0x100000<=a<a+n<=64*1024*1024 for _,a,n in ordered)
    assert all(a[1]+a[2]<=b[1] for a,b in zip(ordered,ordered[1:])),ordered
    inner = [(name,symbols[name],size) for name,size in (
        ('gdt',72),('gs_descriptor',16),('import_request',128),
        ('saved',128),('bridge_context',13536),
        ('user_first',8192),('user_results',4096),('boot_metadata',512),
        ('pml4',4096),('pdpt',4096),('kernel_pd',4096),('copy_pt',4096),
        ('user_pd',4096),('user_pt',4096),('idt',4096),('user_stack',4096),
        ('tss',104),('boot_stack',262144),('fault_stack',16384),('syscall_stack',262144),
        ('initial_frame',160),('observed_frame',160),('raw_before',160),('captured_frame',8),
        ('adapter_request',16),('capture_count',8),('bridge_count',8),
        ('bridge_return_count',8),
        ('context',512),('metadata',256),('initial_context',13536),('bridge_before',13536),('user_before',4096))]
    for name,pre,post in [('gs_descriptor','descriptor_guard_before','descriptor_guard_after'),
                         ('user_first','user_guard_before','user_window_end_guard')]:
        index=next(i for i,r in enumerate(inner) if r[0]==name)
        _,start,size=inner[index]
        assert symbols[pre]+32==start and symbols[post]==start+size
        inner[index]=(name+'-with-guards',start-32,size+64)
    for name in ('import_request','saved','bridge_context','boot_stack','fault_stack','syscall_stack'):
        index=next(i for i,r in enumerate(inner) if r[0]==name)
        _,start,size=inner[index]
        assert symbols[name+'_guard_before']+32==start and symbols[name+'_guard_after']==start+size
        inner[index]=(name+'-with-guards',start-32,size+64)
    inner.sort(key=lambda r:r[1])
    assert all(a[1]+a[2]<=b[1] for a,b in zip(inner,inner[1:])),inner
    loads=[s for s in parsed['segments'] if s['type']==1]
    for name,start,size in inner:
        covering=[s for s in loads if s['physical']<=start and start+size<=s['physical']+s['memory_bytes']]
        assert len(covering)==1 and covering[0]['flags']==6,(name,covering)
    for name in ('.text','.user'):
        section=parsed['sections'][name];start,end=section['address'],section['address']+section['size']
        assert all(a+n<=start or end<=a for _,a,n in inner)
    for name in ('pml4','pdpt','kernel_pd','copy_pt','user_pd','user_pt','idt','user_stack','user_page','user_results','user_first','user_second'):
        assert symbols[name]%4096==0,name
    assert symbols['user_second']==symbols['user_first']+4096
    assert symbols['user_pt']==symbols['pml4']+5*4096
    for prefix,size in (('boot',262144),('fault',16384),('syscall',262144)):
        assert symbols[prefix+'_top']-symbols[prefix+'_stack']==size
        assert symbols[prefix+'_top']%16==0
    assert symbols['user_guard_after']==symbols['user_second']==symbols['user_first']+4096
    layout=[('namespace',0,96),('packet',96,224),('arena',320,4192),('state',4512,9024)]
    assert all(symbols[name]==symbols['bridge_context']+offset for name,offset,_ in layout)
    return dict(context_layout=[dict(name=n,offset=o,bytes=b) for n,o,b in layout],
                user4096_has_immediately_adjacent_guards=True,
                external_bridge_roots=[dict(name=n,address=a,bytes=b) for n,a,b in (
                    ('saved',symbols['saved'],128),('user',USER_BASE,4096),('context',symbols['bridge_context'],13536))],
                symbols=symbols,physical_regions=[dict(name=n,start=a,bytes=s,end=a+s) for n,a,s in ordered],
                resident_regions=[dict(name=n,start=a,bytes=s,end=a+s) for n,a,s in inner],
                all_physical_intervals_disjoint=True, dma_left_guard_included=True,
                user_code_virtual=USER_CODE, user_results_virtual=USER_RESULTS,
                user_stack_virtual=USER_STACK_TOP-4096, copy_virtual=USER_BASE,
                runtime_page_table_observation_required=True)


def call_binding(linked,image,symbols):
    entries=dict(snapshot='native_vfs_snapshot',import_='ext2_vfs_import',gs='native_vfs_syscall_gs',
                 setup='native_syscall_setup',enter='native_enter_user',
                 bridge='native_vfs_resident_bridge',adapter='native_vfs_syscall_frame')
    proof={}
    for name,target_name in entries.items():
        label='import' if name=='import_' else name
        site,end=symbols[label+'_call_site'],symbols[label+'_call_return']
        assert end==site+5
        rows=[]
        for path in (linked,image):
            p=elf(Path(path).read_bytes());s=p['sections']['.text'];at=site-s['address'];code=s['data'][at:at+5]
            assert len(code)==5 and code[0]==0xe8 and end+struct.unpack_from('<i',code,1)[0]==symbols[target_name]
            rows.append(code)
        assert rows[0]==rows[1]
        proof[label]=dict(call_site=site,return_site=end,target=symbols[target_name],
                         target_symbol=target_name,bytes_hex=rows[0].hex(),sha256=sha(rows[0]))
    for path in (linked,image):
        p=elf(Path(path).read_bytes());s=p['sections']['.user'];at=symbols['user_syscall']-s['address']
        assert s['data'][at:at+2]==b'\x0f\x05' and symbols['user_return']==symbols['user_syscall']+2
    return proof


def decode(trace,refusal=False):
    at=0
    def take(size):
        nonlocal at
        value=trace[at:at+size]
        assert len(value)==size,('short trace',at,size,len(trace))
        at+=size
        return value
    result={key:take(size) for key,size in (
        ('boot',512),('import_request',192),('initial_context',13536),('imported_context',13600))}
    assert result['boot'][:8]==b'HXVBBT01'
    calls=[]
    for _ in range(0 if refusal else len(stimulus())):
        assert take(8)==b'HXVBCAL1',('call record',at)
        calls.append({key:take(size) for key,size in CALL_FIELDS})
    assert take(8)==b'HXVBEND1',('final record',at)
    result.update(calls=calls)
    result.update({key:take(size) for key,size in (
        ('metadata',256),('user_results',4096),('completion_frame',160),
        ('final_context',13600),('final_import_request',192),('final_saved',192),
        ('descriptor',80),('final_user',8256),('stack_guards',192),
        ('device_context',320),('dma',DMA_BYTES+64),
        ('snapshot',IMAGE_BYTES+64),('page_tables',24576))})
    assert at==len(trace),('trace trailing bytes',len(trace)-at)
    return result


def observe(trace,disk,fixture,variant,hardware_events,refusal=False):
    data=decode(trace,refusal)
    symbols=variant['physical_binding']['symbols']
    wanted=[] if refusal else expected_calls(fixture,symbols)
    initial_state=bytes(STATE_BYTES) if refusal else wanted[0]['state_before']
    imported=initial_context(initial_state)
    packet=import_packet(refusal).ljust(128,b'\xcc')
    header=struct.unpack('<64Q',data['boot'])
    assert header[1:7]==(1,int(refusal),IMAGE_BYTES,SECTORS,0,(-2)&MASK if refusal else 0)
    assert header[7]==header[8]==header[10]==header[11]==symbols['boot_top']
    assert header[9]&0x600==0 and header[12]&0x600==0 and header[9]&2 and header[12]&2
    assert header[13:20]==(0x18,len(import_packet(refusal)),STATE_BYTES,0,0,0,0)
    assert header[20:26]==header[26:32]==CALLEE
    assert header[32:36]==tuple(symbols[n] for n in (
        'snapshot_call_site','snapshot_call_return','import_call_site','import_call_return'))
    assert header[36:]==(0,)*28
    assert data['initial_context']==initial_context(bytes(STATE_BYTES))
    guarded(data['import_request'],packet,'boot import packet')
    guarded(data['imported_context'],imported,'entire context after native import')
    summaries=[];top=symbols['syscall_top'];descriptor=symbols['gs_descriptor']
    for index,(actual,expected) in enumerate(zip(data['calls'],wanted)):
        for key in ('raw_before','raw_after','bridge_before','user_before'):
            assert actual[key]==expected[key],(index,key,'complete root mismatch')
        guarded(actual['saved'],expected['saved'],str(index)+':immutable bridge saved root')
        guarded(actual['bridge_after'],expected['bridge_after'],str(index)+':entire bridge context')
        guarded(actual['user'],expected['user']+NEIGHBOUR,str(index)+':user and neighbour')
        assert actual['user'][32+4096:64+4096]==GUARD,'immediately adjacent user4096 suffix'
        context=struct.unpack('<64Q',actual['context'])
        assert context[:4]==(index,top-160,top-168,top-224)
        assert context[4]&0x600==0 and context[4]&2
        assert context[5:13]==(descriptor,0,top,8,0x10,0,0,0)
        assert context[13:16]==(expected['result'],0,0)
        assert context[16]&0x600==0 and context[16]&2
        assert context[17:20]==(descriptor,0,top)
        assert context[20:26]==CALLEE and context[26]==top-224
        assert context[27:30]==(index+1,)*3 and context[30:35]==(0,)*5
        assert context[35:39]==(symbols['native_vfs_resident_bridge'],symbols['bridge_call_return'],top-224,top-224)
        assert context[39:45]==(symbols['saved'],128,USER_BASE,4096,symbols['bridge_context'],BRIDGE_BYTES)
        assert context[45:]==(0,)*19
        assert data['user_results'][index*160:(index+1)*160]==expected['user_registers'],(index,'actual CPL3 return')
        summaries.append(dict(index=index,label=expected['label'],raw_number=expected['nr'],
            linux_number=unified.get(expected['packet']),result=expected['signed_result'],
            full_u64_result=expected['result'],only_captured_rax_changed=True,
            roots={key:dict(bytes=len(expected[key]),sha256=sha(expected[key])) for key in (
                'raw_before','raw_after','saved','bridge_before','bridge_after','user_before','user','user_registers')},
            bridge_call_attempts=index+1,bridge_call_returns=index+1,context=list(context)))
    final_context=imported if refusal else wanted[-1]['bridge_after']
    final_user=b'\x7c'*4096 if refusal else wanted[-1]['user']
    final_saved=b'\xcc'*128 if refusal else wanted[-1]['saved']
    guarded(data['final_context'],final_context,'final entire bridge context')
    guarded(data['final_user'],final_user+NEIGHBOUR,'final user and neighbour')
    guarded(data['final_import_request'],packet,'final immutable import packet')
    guarded(data['final_saved'],final_saved,'final saved root')
    guarded(data['descriptor'],words(0,0) if refusal else words(symbols['syscall_callback'],top),'GS descriptor')
    assert data['stack_guards']==GUARD*6
    result_page=bytearray(4096)
    if not refusal:
        for index,row in enumerate(wanted):
            result_page[index*160:(index+1)*160]=row['user_registers']
        result_page[3584:3744]=wanted[-1]['user_registers']
        result_page[4000:4008]=words(len(wanted))
    assert data['user_results']==result_page,'entire actual CPL3 result page'
    meta=struct.unpack('<32Q',data['metadata'])
    assert meta[12]&0x80010001==0x80010001 and meta[13]==symbols['pml4']
    assert meta[14]&0x20 and not meta[14]&0x211000
    for at,name,permission in ((15,'user_first',NX|7),(16,'user_second',NX|7),
                              (17,'user_page',5),(18,'user_results',NX|7),(19,'user_stack',NX|7)):
        assert meta[at]&~0x60==symbols[name]|permission
    complete_rip=USER_CODE+symbols['user_complete_after']-symbols['user_page']
    assert meta[20:26]==(len(wanted),len(wanted),len(wanted),0,0,0)
    assert meta[26:]==((0 if refusal else top),(0 if refusal else symbols['syscall_callback']),
                       top,complete_rip,symbols['syscall_stack'],0)
    if refusal:
        assert meta[:12]==(0,)*12
        assert data['completion_frame']==bytes(160) and hardware_events==[]
    else:
        assert meta[:12]==(128,0,0,0x18,0,0,descriptor,0x3b,
                            0x30000800000000,0x47700,HIGH+symbols['native_syscall_capture'],0xd01)
        regs=dict(raw.SEEDS,rax=0xc0dec0dec0dec0de,rdi=len(wanted),rsi=USER_RESULTS,
                  rdx=len(wanted),rcx=0,r11=0x202,rsp=USER_STACK_TOP)
        complete=words(*(regs[n] for n in raw.RAW_ORDER),complete_rip,0x43,0x202,USER_STACK_TOP,0x3b)
        assert data['completion_frame']==complete,'full completion interrupt frame'
        assert len(hardware_events)==1,hardware_events
        event=hardware_events[0]
        assert (event['vector'],event['software'],event['cpl'],event['cs'],event['error'],event['rip'])==(
            128,True,3,0x43,0,USER_CODE+symbols['user_complete']-symbols['user_page'])
        assert event['cr2']==0 and event['cr3']==symbols['pml4'] and event['rflags']==0x202
        assert tuple(event['registers'][n] for n in raw.RAW_ORDER)==struct.unpack('<20Q',complete)[:15]
        assert event['registers']['rsp']==USER_STACK_TOP
    assert data['device_context'][:32]==b'\xa1'*32 and data['device_context'][-32:]==b'\xa2'*32
    device=dict(zip(block.CONTEXT_FIELDS,struct.unpack('<32Q',data['device_context'][32:-32])))
    controlled=dict(magic=int.from_bytes(b'VBLK0003','little'),phase=1,pci_target=0x80002000,
        guest_features=0,queue_size=1024,queue_pfn=DMA_BASE>>12,capacity_sectors=SECTORS,
        avail_idx=SECTORS,last_used_idx=SECTORS,request_sector=SECTORS-1,request_op=1,
        submissions=SECTORS,completions=SECTORS,last_used_head=0,last_used_len=513,
        last_status_byte=0,last_result=1,device_status=7,pci_identity=0x10011af4,failure_code=0)
    assert {n:device[n] for n in controlled}==controlled and device['polls']>=SECTORS
    assert device['last_isr'] in (0,1)
    assert data['dma'][:32]==b'\xf1'*32 and data['dma'][-32:]==b'\xf2'*32
    block.dma_expected(data['dma'][32:-32],dict(ordinal=SECTORS,operation=1,
                       sector=SECTORS-1,payload=disk[-512:]),[513]*1024)
    assert data['snapshot']==b'\x91'*32+disk+b'\x92'*32,'complete immutable disk snapshot'
    mapping=page_tables(data['page_tables'],symbols)
    count=len(wanted)
    return dict(native_snapshot_calls=1,native_import_calls=1,native_sector_reads=SECTORS,
        native_polls=device['polls'],actual_cpl3_syscalls=count,completed_cpl3_returns=count,
        actual_native_bridge_calls=count,completed_native_bridge_returns=count,
        native_frame_adapter_calls=2*count,internal_packet_staging_dispatch_call_counts_measured=False,
        intermediate_staging_observed=False,no_faults=True,
        complete_bridge_context_bytes_compared=(2*count+3)*BRIDGE_BYTES,
        complete_canonical_state_bytes_compared=(2*count+3)*STATE_BYTES,
        complete_user_and_neighbour_bytes_compared=count*12288+8192,
        complete_saved_bytes_compared=(count+1)*128,
        complete_raw_frame_bytes_compared=2*count*160+160,
        complete_cpl3_result_bytes_compared=4096,complete_dma_bytes_compared=DMA_BYTES,
        complete_snapshot_bytes_compared=IMAGE_BYTES,immutable_import_packet_and_namespace=True,
        all_external_root_canaries_checked=True,user4096_immediate_suffix_checked=True,
        all_callee_saved_registers_checked=True,stack_if_df_and_gs_checked=True,
        physical_mapping=mapping,device_context=device,metadata=list(meta),boot_metadata=list(header),
        results=summaries,private_resident_vfs=True,per_read_ext2_backend=False,ext2_mount=False,
        generic_process_ownership_qualified=False,syscall_fault_recovery_qualified=False,
        second_file_refusal_before_user_entry=refusal)
