#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent whole-root models and physical/trace checks for ext2 syscalls.

The guest consumes independently authored file bytes only through virtio and the
native ext2 importer. This module never supplies expected file data to the guest.
"""
from __future__ import annotations
import json
from pathlib import Path
import re
import struct
import ext2_virtio_support as common
import ext2_vfs_host_support as host
import vfs_unified_dispatch_support as unified
import usercopy_syscall_support as raw
import virtio_blk_legacy_support as block

ROOT = common.ROOT
FIXTURE = ROOT / 'tests/fixtures/x86_ext2_vfs_syscall.S'
LINKER = ROOT / 'tests/fixtures/x86_vfs_usercopy_syscall.ld'
USER_CODE, USER_RESULTS, USER_STACK_TOP = 0x40000000, 0x40001000, 0x40003000
USER_BASE, USER_BYTES, STATE_BYTES, ARENA_BYTES = 0x600000, 4096, 9024, 4192
IMAGE_BASE, IMAGE_BYTES, SECTORS = 0x800000, 4194304, 8192
DMA_BASE, DMA_BYTES, CTX_BASE, CTX_BYTES = 0x400000, 0x9000, 0x500000, 256
HIGH, MASK, NX = 0xffff800000000000, (1 << 64) - 1, 1 << 63
GUARD = b'\xa5' * 32
CALLEE = (0x1011121314151617, 0x2021222324252627, 0x3031323334353637,
          0x4041424344454647, 0x5051525354555657, 0x6061626364656667)
sha, identity, elf, write_json = common.sha, common.identity, common.elf, common.write_json
CALL_FIELDS = (('context', 512), ('raw_before', 160), ('raw_after', 160),
               ('saved', 192), ('namespace', 160), ('packet_before', 224),
               ('packet', 288), ('arena_before', 4192), ('arena_staged', 4192),
               ('arena', 4256), ('state_before', 9024), ('state', 9088),
               ('user_before', 4096), ('user', 8256))


def words(*values):
    return struct.pack('<' + 'Q' * len(values), *(v & MASK for v in values))


def stimulus():
    """Fixed syscall instructions/arguments; no disk content or random oracle."""
    rows = [
        ('open-alpha-cloexec', 2, USER_BASE+32, 524288, 0, 0),
        ('read-alpha-31', 0, 0, USER_BASE+128, 31, 0),
        ('dup-alpha', 32, 0, 0, 0, 0),
        ('read-shared-37', 0, 1, USER_BASE+256, 37, 0),
        ('pread-shared-19-at9', 17, 1, USER_BASE+19, 19, 9),
        ('seek-current', 8, 0, 0, 1, 0),
        ('seek-end-minus17', 8, 0, -17, 2, 0),
        ('read-short17', 0, 1, USER_BASE+192, 64, 0),
        ('read-eof', 0, 0, USER_BASE+4000, 1, 0),
        ('seek-full64', 8, 0, 4294967309, 0, 0),
        ('seek-shared-zero', 8, 1, 0, 0, 0),
        ('open-beta-high32', 0x13579bdf00000002, USER_BASE+64, 0, 0, 0),
        ('read-beta-3073', 0, 2, USER_BASE, 4096, 0),
        ('pread-zero-limit', 17, 2, USER_BASE+4096, 0, (1 << 63)-1),
        ('close-alias', 3, 1, 0, 0, 0),
        ('read-closed-ebadf', 0, 1, USER_BASE+64, 1, 0),
        ('close-alpha', 3, 0, 0, 0, 0),
        ('close-beta', 3, 2, 0, 0, 0),
        ('reopen-alpha', 2, USER_BASE+32, 0, 0, 0),
        ('read-reopened16', 0, 0, USER_BASE+77, 16, 0),
        ('close-reopened', 3, 0, 0, 0, 0),
        ('unsupported-enosys', 39, 0, 0, 0, 0),
    ]
    assert len(rows) == 22
    return [dict(label=r[0], nr=r[1], rdi=r[2] & MASK, rsi=r[3] & MASK,
                 rdx=r[4], r10=r[5], fill=0xa0+i) for i, r in enumerate(rows)]


def import_packet(refusal=False):
    return host.import_request('/vfs/alpha.bin', '/vfs/missing.bin' if refusal else '/vfs/beta.bin')


def prepare_inputs(output, refusal=False):
    output = Path(output)
    output.mkdir(parents=True, exist_ok=False)
    paths = {'import-request.bin': import_packet(refusal), 'namespace.bin': host.namespace(),
             'syscall-plan.bin': b''.join(words(r['nr'], r['rdi'], r['rsi'], r['rdx'], r['r10'],
                     int.from_bytes(bytes([r['fill']])*8, 'little')) for r in stimulus())}
    for name, value in paths.items():
        (output/name).write_bytes(value)
    assert len(paths['import-request.bin']) <= 128
    result = dict(refusal=refusal, stimulus=stimulus(),
                  files={name: identity(output/name) for name in paths},
                  expected_file_contents_embedded=False)
    write_json(output/'inputs.json', result)
    return result


def user_page(index):
    result = bytearray(bytes([stimulus()[index]['fill']])*4096)
    result[32:40] = b'alpha\0\0\0'
    result[64:72] = b'beta\0\0\0\0'
    return bytes(result)


def expected_calls(fixture, symbols):
    contents = []
    for path in ('/vfs/alpha.bin', '/vfs/beta.bin'):
        row = fixture['files'][path]
        data = Path(row['payload_path']).read_bytes()
        assert sha(data) == row['sha256'] and len(data) == row['size']
        contents.append(data)
    assert tuple(map(len, contents)) == (4096, 3073)
    model = host.imported_model(*contents)
    state, arena = host.canonical(model), b'\xa5'*ARENA_BYTES
    rip = USER_CODE + symbols['user_return'] - symbols['user_page']
    result = []
    for index, call in enumerate(stimulus()):
        regs = dict(raw.SEEDS, rax=call['nr'], rdi=call['rdi'], rsi=call['rsi'],
                    rdx=call['rdx'], r10=call['r10'], rcx=rip, r11=0x202,
                    rsp=USER_STACK_TOP)
        before_raw = words(*(regs[n] for n in raw.RAW_ORDER), rip, 0x43, 0x202, USER_STACK_TOP, 0x3b)
        saved = words(*(regs[n] for n in raw.SAVED_ORDER))
        packet = saved + host.namespace()
        before_user = user_page(index)
        staged = before_user + arena[4096:]
        value, updated_packet, after_arena, after_state = unified.model_result(model, packet, staged, state)
        returned = dict(regs, rax=value)
        after_raw = before_raw[:112] + words(value) + before_raw[120:]
        user_regs = words(*(returned[n] for n in raw.RAW_ORDER), USER_STACK_TOP, 0x202, 0x43, 0x3b, 0x3b)
        if host.signed(value) < 0:
            assert state == after_state
        result.append(dict(index=index, **call, result=value, signed_result=host.signed(value),
                    raw_before=before_raw, raw_after=after_raw, saved=saved,
                    packet_before=packet, packet=updated_packet,
                    arena_before=arena, arena_staged=staged, arena=after_arena,
                    state_before=state, state=after_state, user_before=before_user,
                    user=after_arena[:4096], user_registers=user_regs))
        state, arena = after_state, after_arena
    assert [r['signed_result'] for r in result] == [0,31,1,37,19,68,4079,17,0,4294967309,0,2,3073,0,0,-9,0,0,0,16,0,-38]
    return result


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
        ('gdt',72),('gs_descriptor',16),('import_request',128),('namespace',96),
        ('saved',128),('packet',224),('arena',4192),('state',9024),
        ('user_first',8192),('user_results',4096),('boot_metadata',512),
        ('pml4',4096),('pdpt',4096),('kernel_pd',4096),('copy_pt',4096),
        ('user_pd',4096),('user_pt',4096),('idt',4096),('user_stack',4096),
        ('tss',104),('boot_stack',262144),('fault_stack',16384),('syscall_stack',262144),
        ('initial_frame',160),('observed_frame',160),('raw_before',160),('captured_frame',8),
        ('adapter_request',16),('capture_count',8),('dispatch_count',8),
        ('dispatch_return_count',8),('packet_count',8),('stage_in_count',8),('stage_out_count',8),
        ('context',512),('metadata',256),('initial_state',9024),('state_before',9024),
        ('packet_before',224),('arena_before',4192),('arena_staged',4192),('user_before',4096))]
    for name,pre,post in [('gs_descriptor','descriptor_guard_before','descriptor_guard_after'),
                         ('user_first','user_guard_before','user_guard_after')]:
        index=next(i for i,r in enumerate(inner) if r[0]==name)
        _,start,size=inner[index]
        assert symbols[pre]+32==start and symbols[post]==start+size
        inner[index]=(name+'-with-guards',start-32,size+64)
    for name in ('import_request','namespace','saved','packet','arena','state','boot_stack','fault_stack','syscall_stack'):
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
    return dict(symbols=symbols,physical_regions=[dict(name=n,start=a,bytes=s,end=a+s) for n,a,s in ordered],
                resident_regions=[dict(name=n,start=a,bytes=s,end=a+s) for n,a,s in inner],
                all_physical_intervals_disjoint=True, dma_left_guard_included=True,
                user_code_virtual=USER_CODE, user_results_virtual=USER_RESULTS,
                user_stack_virtual=USER_STACK_TOP-4096, copy_virtual=USER_BASE,
                runtime_page_table_observation_required=True)


def call_binding(linked,image,symbols):
    entries=dict(snapshot='native_vfs_snapshot',import_='ext2_vfs_import',gs='native_vfs_syscall_gs',
                 setup='native_syscall_setup',enter='native_enter_user',packet='native_vfs_open_packet',
                 stage_in='native_vfs_user_stage_in',dispatch='native_linux_vfs_dispatch',
                 stage_out='native_vfs_user_stage_out',adapter='native_vfs_syscall_frame')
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


def decode(trace, refusal=False):
    at=0
    def take(size):
        nonlocal at
        value=trace[at:at+size]
        assert len(value)==size,('short trace',at,size,len(trace))
        at+=size
        return value
    result={key:take(size) for key,size in (
        ('boot',512),('import_request',192),('initial_state',9024),
        ('imported_state',9088),('initial_namespace',160))}
    assert result['boot'][:8]==b'HXVSBT01'
    calls=[]
    for _ in range(0 if refusal else len(stimulus())):
        assert take(8)==b'HXVSCAL1',('call record',at)
        calls.append({key:take(size) for key,size in CALL_FIELDS})
    assert take(8)==b'HXVSEND1',('final record',at)
    result.update(calls=calls)
    result.update({key:take(size) for key,size in (
        ('metadata',256),('user_results',4096),('completion_frame',160),
        ('final_state',9088),('final_import_request',192),('final_namespace',160),
        ('descriptor',80),('final_user',8256),('stack_guards',192),
        ('device_context',320),('dma',DMA_BYTES+64),
        ('snapshot',IMAGE_BYTES+64),('page_tables',24576))})
    assert at==len(trace),('trace trailing bytes',len(trace)-at)
    return result


def guarded(actual, expected, label):
    assert actual==GUARD+expected+GUARD,('complete guarded bytes',label,
        next((i for i,(a,b) in enumerate(zip(actual,GUARD+expected+GUARD)) if a!=b),None))


def page_tables(raw_bytes, symbols):
    actual=struct.unpack('<3072Q',raw_bytes)
    expected=[0]*3072
    expected[0]=symbols['pdpt']|7
    expected[256]=symbols['pdpt']|3
    expected[512]=symbols['kernel_pd']|7
    expected[513]=symbols['user_pd']|7
    for i in range(512):
        expected[1024+i]=(i<<21)|0x83
    expected[1027]=symbols['copy_pt']|7
    expected[1536]=symbols['user_first']|NX|7
    expected[1537]=symbols['user_second']|NX|7
    expected[1536+511]=0x7ff000|NX|3
    expected[2048]=symbols['user_pt']|7
    expected[2560]=symbols['user_page']|5
    expected[2561]=symbols['user_results']|NX|7
    expected[2562]=symbols['user_stack']|NX|7
    assert tuple(v & ~0x60 for v in actual)==tuple(expected),'complete observed page tables'
    def translate(address):
        indices=((address>>39)&511,(address>>30)&511,(address>>21)&511,(address>>12)&511)
        tables={symbols[name]:actual[i*512:(i+1)*512] for i,name in enumerate(
            ('pml4','pdpt','kernel_pd','copy_pt','user_pd','user_pt'))}
        pointer=symbols['pml4'];user=True;writable=True;nx=False
        for level,index in enumerate(indices):
            entry=tables[pointer][index]
            assert entry&1,('missing mapping',hex(address),level,index)
            user=user and bool(entry&4);writable=writable and bool(entry&2);nx=nx or bool(entry&NX)
            if level==2 and entry&128:
                physical=(entry&0x000fffffffe00000)+(address&0x1fffff)
                break
            pointer=entry&0x000ffffffffff000
        else:
            physical=pointer+(address&4095)
        return dict(virtual=address,physical=physical,user=user,writable=writable,executable=not nx)
    mappings={name:translate(address) for name,address in (
        ('user-code',USER_CODE),('user-results',USER_RESULTS),('user-stack',USER_STACK_TOP-4096),
        ('copy-first',USER_BASE),('copy-neighbour',USER_BASE+4096),('dma',DMA_BASE),
        ('snapshot',IMAGE_BASE),('snapshot-left-guard',IMAGE_BASE-32),
        ('state',symbols['state']),('arena',symbols['arena']),
        ('high-lstar',HIGH+symbols['native_syscall_capture']))}
    for key,name,writable,executable in (
        ('user-code','user_page',False,True),('user-results','user_results',True,False),
        ('user-stack','user_stack',True,False),('copy-first','user_first',True,False),
        ('copy-neighbour','user_second',True,False)):
        value=mappings[key]
        assert value['physical']==symbols[name] and value['user']
        assert value['writable']==writable and value['executable']==executable
    assert len({mappings[k]['physical'] for k in ('user-code','user-results','user-stack','copy-first','copy-neighbour')})==5
    assert all(not mappings[k]['user'] for k in ('dma','snapshot','snapshot-left-guard','state','arena','high-lstar'))
    assert mappings['snapshot-left-guard']['physical']==IMAGE_BASE-32
    assert mappings['dma']['physical']==DMA_BASE and mappings['snapshot']['physical']==IMAGE_BASE
    assert mappings['high-lstar']['physical']==symbols['native_syscall_capture']
    return dict(all_3072_entries_compared=True,only_hardware_access_dirty_bits_masked=True,
                mappings=mappings,distinct_owned_user_physical_pages=True,
                private_arena_and_canonical_state_supervisor_only=True,
                high_alias_supervisor_only=True,sha256=sha(raw_bytes))


def observe(trace, disk, fixture, variant, hardware_events, refusal=False):
    data=decode(trace,refusal)
    symbols=variant['physical_binding']['symbols']
    wanted=[] if refusal else expected_calls(fixture,symbols)
    initial=(bytes(STATE_BYTES) if refusal else wanted[0]['state_before'])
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
    assert data['initial_state']==bytes(STATE_BYTES)
    guarded(data['import_request'],packet,'boot import packet')
    guarded(data['imported_state'],initial,'native imported canonical state')
    guarded(data['initial_namespace'],host.namespace(),'initial namespace')
    summaries=[];top=symbols['syscall_top'];descriptor=symbols['gs_descriptor']
    for index,(actual,expected) in enumerate(zip(data['calls'],wanted)):
        for key in ('raw_before','raw_after','packet_before','arena_before','arena_staged','state_before','user_before'):
            assert actual[key]==expected[key],(index,key,'complete root mismatch')
        for key in ('saved','packet','arena','state'):
            guarded(actual[key],expected[key],str(index)+':'+key)
        guarded(actual['namespace'],host.namespace(),str(index)+':namespace')
        guarded(actual['user'],expected['user']+b'\x6d'*4096,str(index)+':user and neighbour')
        context=struct.unpack('<64Q',actual['context'])
        assert context[:4]==(index,top-160,top-168,top-224)
        assert context[4]&0x600==0 and context[4]&2
        assert context[5:13]==(descriptor,0,top,8,0x10,0,0,0)
        assert context[13:16]==(expected['result'],0,0)
        assert context[16]&0x600==0 and context[16]&2
        assert context[17:20]==(descriptor,0,top)
        assert context[20:26]==CALLEE and context[26]==top-224
        assert context[27:33]==(index+1,)*6 and context[33:35]==(0,0)
        assert context[35:39]==(symbols['native_linux_vfs_dispatch'],symbols['dispatch_call_return'],top-224,top-224)
        assert context[39:45]==(symbols['saved'],128,symbols['namespace'],96,symbols['packet'],224)
        assert context[45:49]==(USER_BASE,4096,symbols['arena'],4192)
        assert context[49:55]==(symbols['packet'],224,symbols['arena'],4192,symbols['state'],9024)
        assert context[55:59]==(symbols['arena'],4192,USER_BASE,4096)
        assert context[59:]==(0,)*5
        assert data['user_results'][index*160:(index+1)*160]==expected['user_registers'],(index,'actual CPL3 return')
        summaries.append(dict(index=index,label=expected['label'],raw_number=expected['nr'],
            linux_number=unified.get(expected['packet']),result=expected['signed_result'],
            full_u64_result=expected['result'],only_captured_rax_changed=True,
            roots={key:dict(bytes=len(expected[key]),sha256=sha(expected[key])) for key in (
                'raw_before','raw_after','saved','packet_before','packet','arena_before','arena_staged','arena',
                'state_before','state','user_before','user','user_registers')},context=list(context)))
    final_state=initial if refusal else wanted[-1]['state']
    final_user=b'\x7c'*4096 if refusal else wanted[-1]['user']
    guarded(data['final_state'],final_state,'final canonical state')
    guarded(data['final_user'],final_user+b'\x6d'*4096,'final user and neighbour')
    guarded(data['final_import_request'],packet,'final immutable import packet')
    guarded(data['final_namespace'],host.namespace(),'final namespace')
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
        native_packet_calls=count,native_stage_in_calls=count,native_dispatch_calls=count,
        native_stage_out_calls=count,native_frame_adapter_calls=2*count,
        no_faults=True,complete_canonical_state_bytes_compared=(2*count+3)*STATE_BYTES,
        complete_arena_bytes_compared=3*count*ARENA_BYTES,
        complete_user_and_neighbour_bytes_compared=count*12288+8192,
        complete_saved_bytes_compared=count*128,complete_packet_bytes_compared=count*448,
        complete_raw_frame_bytes_compared=2*count*160+160,
        complete_cpl3_result_bytes_compared=4096,complete_dma_bytes_compared=DMA_BYTES,
        complete_snapshot_bytes_compared=IMAGE_BYTES,immutable_import_packet_and_namespace=True,
        all_canaries_checked=True,all_callee_saved_registers_checked=True,
        stack_if_df_and_gs_checked=True,physical_mapping=mapping,device_context=device,
        metadata=list(meta),boot_metadata=list(header),results=summaries,
        private_resident_vfs=True,per_read_ext2_backend=False,ext2_mount=False,
        generic_process_ownership_qualified=False,syscall_fault_recovery_qualified=False,
        second_file_refusal_before_user_entry=refusal)
