#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Disk-authored ELF program, whole-root models and executable origin checks.

No user instruction is embedded in the boot image. The standalone program,
random code/data tokens and actual ext2 files are authored only after all boot
variants and native object closures have been frozen.
"""
from __future__ import annotations
from pathlib import Path
import secrets
import struct
import time
import ext2_vfs_bridge_guest_support as previous
import ext2_vfs_fixture_support as vfs_fixtures
import ext2_fixture_support as fixtures
import test_elf64_load_segments as elf_oracle
ROOT=previous.ROOT
FIXTURE=ROOT/'tests/fixtures/x86_ext2_vfs_disk_exec.S'
USER_PROGRAM_TEMPLATE=ROOT/'tests/fixtures/x86_ext2_vfs_bridge.S'
LINKER=previous.LINKER
USER_CODE,USER_RESULTS,USER_STACK_TOP=previous.USER_CODE,previous.USER_RESULTS,previous.USER_STACK_TOP
USER_STACK,USER_RSP,USER_DATA=0x40002000,0x40002f80,0x40004000
USER_BASE,USER_BYTES,STATE_BYTES=previous.USER_BASE,previous.USER_BYTES,previous.STATE_BYTES
IMAGE_BASE,IMAGE_BYTES,SECTORS=previous.IMAGE_BASE,previous.IMAGE_BYTES,previous.SECTORS
DMA_BASE,DMA_BYTES,CTX_BASE,CTX_BYTES=previous.DMA_BASE,previous.DMA_BYTES,previous.CTX_BASE,previous.CTX_BYTES
HIGH,MASK,NX=previous.HIGH,previous.MASK,previous.NX
GUARD,CALLEE=previous.GUARD,previous.CALLEE
sha,identity,elf,write_json=previous.sha,previous.identity,previous.elf,previous.write_json
words,guarded=previous.words,previous.guarded
host,raw,block,unified=previous.host,previous.raw,previous.block,previous.unified
stimulus,import_packet=previous.stimulus,previous.import_packet
BRIDGE_BYTES,STATE_OFFSET=13536,4512
ELF_MAX=65536
NEIGHBOUR=previous.NEIGHBOUR
CALL_FIELDS=previous.CALL_FIELDS
initial_context=previous.initial_context
SCENARIOS={'normal':0,'missing-second':1,'bad-magic':2}


def prepare_inputs(output,scenario):
    output=Path(output);output.mkdir(parents=True,exist_ok=False)
    values={'import-request.bin':import_packet(scenario==1),'namespace.bin':host.namespace()}
    for name,value in values.items():(output/name).write_bytes(value)
    result=dict(scenario=scenario,files={name:identity(output/name) for name in values},
                no_user_program_or_expected_file_data_in_boot_inputs=True)
    write_json(output/'inputs.json',result)
    return result


def expected_stack(entry):
    return b'\xa5'*3968+words(0,0,0,3,USER_CODE+64,4,56,5,2,6,4096,9,entry,0,0,0)


def user_page(index):
    return previous.previous.user_page(index)

def expected_calls(fixture, symbols):
    contents = []
    for path in ('/vfs/alpha.bin', '/vfs/beta.bin'):
        row = fixture['files'][path]
        data = Path(row['payload_path']).read_bytes()
        assert sha(data) == row['sha256'] and len(data) == row['size']
        contents.append(data)
    assert tuple(map(len, contents)) == (4096, 3073)
    model = host.imported_model(*contents)
    state, arena = host.canonical(model), b'\xa5'*4192
    rip = fixture['program']['symbols']['user_return']
    result = []
    for index, call in enumerate(stimulus()):
        regs = dict(raw.SEEDS, rax=call['nr'], rdi=call['rdi'], rsi=call['rsi'],
                    rdx=call['rdx'], r10=call['r10'], rcx=rip, r11=0x202,
                    rsp=USER_RSP)
        before_raw = words(*(regs[n] for n in raw.RAW_ORDER), rip, 0x43, 0x202, USER_RSP, 0x3b)
        saved = words(*(regs[n] for n in raw.SAVED_ORDER))
        packet = saved + host.namespace()
        before_user = user_page(index)
        staged = before_user + arena[4096:]
        value, updated_packet, after_arena, after_state = unified.model_result(model, packet, staged, state)
        returned = dict(regs, rax=value)
        after_raw = before_raw[:112] + words(value) + before_raw[120:]
        user_regs = words(*(returned[n] for n in raw.RAW_ORDER), USER_RSP, 0x202, 0x43, 0x3b, 0x3b)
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
    context=initial_context(result[0]['state_before'])
    for row in result:
        row['bridge_before']=context
        context=host.namespace()+row['packet']+row['arena']+row['state']
        row['bridge_after']=context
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
        ('gdt',72),('gs_descriptor',16),('import_request',128),
        ('saved',128),('bridge_context',13536),
        ('user_first',8192),('user_results',4096),('boot_metadata',512),
        ('pml4',4096),('pdpt',4096),('kernel_pd',4096),('copy_pt',4096),
        ('user_pd',4096),('user_pt',4096),('idt',4096),('user_stack',4096),
        ('user_page',4096),('user_data',4096),('exec_stat_request',64),('exec_read_request',64),
        ('file_stat',64),('elf_envelope',65576),('load_reply',32),('load_scratch',64),
        ('selector',16),('fill_receipt',16),('stack_request',40),('stack_receipt',16),
        ('exec_metadata',512),('exec_records',1536),('exec_record_pointer',8),
        ('selector_snapshots',32),('plan_snapshots',80),('fill_snapshots',32),
        ('prepared_code',4096),('prepared_data',4096),('prepared_stack',4096),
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
    for name in ('import_request','saved','bridge_context','boot_stack','fault_stack','syscall_stack',
                 'user_page','user_data','user_stack','exec_stat_request','exec_read_request',
                 'file_stat','elf_envelope','load_reply','load_scratch','selector','fill_receipt',
                 'stack_request','stack_receipt','initial_frame'):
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
    assert '.user' not in parsed['sections'], 'no embedded user executable section'
    initial_data=parsed['sections']['.data']
    for name,size in (('user_page',4096),('user_data',4096),('user_stack',4096),('elf_envelope',65576)):
        at=symbols[name]-initial_data['address']
        assert initial_data['data'][at:at+size]==b'\xa5'*size,('boot contains only poisoned storage',name)
    assert symbols['elf_file']==symbols['elf_envelope']+40
    assert symbols['prepared_data']==symbols['prepared_code']+4096
    assert symbols['prepared_stack']==symbols['prepared_code']+8192
    for name in ('.text',):
        section=parsed['sections'][name];start,end=section['address'],section['address']+section['size']
        assert all(a+n<=start or end<=a for _,a,n in inner)
    for name in ('pml4','pdpt','kernel_pd','copy_pt','user_pd','user_pt','idt','user_stack','user_page','user_results','user_first','user_second','user_data'):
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
                user_stack_virtual=USER_STACK, user_data_virtual=USER_DATA, copy_virtual=USER_BASE,
                native_initial_rsp=USER_RSP, no_embedded_user_executable=True,
                runtime_page_table_observation_required=True)


def page_tables(raw_bytes, symbols, layout):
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
    expected[2564]=symbols['user_data']|NX|7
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
        ('user-code',USER_CODE),('user-results',USER_RESULTS),('user-stack',USER_STACK),('user-data',USER_DATA),
        ('copy-first',USER_BASE),('copy-neighbour',USER_BASE+4096),('dma',DMA_BASE),
        ('snapshot',IMAGE_BASE),('snapshot-left-guard',IMAGE_BASE-32),
        ('state',symbols['state']),('arena',symbols['arena']),
        ('high-lstar',HIGH+symbols['native_syscall_capture']))}
    for key,name,writable,executable in (
        ('user-code','user_page',False,True),('user-results','user_results',True,False),
        ('user-stack','user_stack',True,False),('user-data','user_data',True,False),('copy-first','user_first',True,False),
        ('copy-neighbour','user_second',True,False)):
        value=mappings[key]
        assert value['physical']==symbols[name] and value['user']
        assert value['writable']==writable and value['executable']==executable
    assert len({mappings[k]['physical'] for k in ('user-code','user-results','user-stack','user-data','copy-first','copy-neighbour')})==6
    assert all(not mappings[k]['user'] for k in ('dma','snapshot','snapshot-left-guard','state','arena','high-lstar'))
    assert mappings['snapshot-left-guard']['physical']==IMAGE_BASE-32
    assert mappings['dma']['physical']==DMA_BASE and mappings['snapshot']['physical']==IMAGE_BASE
    assert mappings['high-lstar']['physical']==symbols['native_syscall_capture']
    assert actual[2563]==0, 'guard page between stack and ELF data remains absent'
    complete_regions=[]
    for region in layout['physical_regions']+layout['resident_regions']:
        start,end=region['start'],region['end']
        addresses={start,end-1,*range((start+4095)&~4095,end,4096)}
        for address in addresses:
            resolved=translate(address)
            assert resolved['physical']==address and not resolved['user'],(region,resolved)
        complete_regions.append(dict(name=region['name'],start=start,end=end,observed_points=len(addresses)))
    return dict(all_3072_entries_compared=True, user_stack_guard_page_absent=True,only_hardware_access_dirty_bits_masked=True,
                mappings=mappings,distinct_owned_user_physical_pages=True,
                private_arena_and_canonical_state_supervisor_only=True,
                high_alias_supervisor_only=True,all_owned_regions_supervisor_identity_mapped=complete_regions,
                sha256=sha(raw_bytes))


def call_binding(linked,image,symbols):
    entries=dict(snapshot='native_vfs_snapshot',import_='ext2_vfs_import',gs='native_vfs_syscall_gs',
                 setup='native_syscall_setup',enter='native_enter_user',
                 bridge='native_vfs_resident_bridge',adapter='native_vfs_syscall_frame',
                 parser='native_disk_exec_parser',load='native_disk_exec_load',
                 plan='native_disk_exec_plan',fill='native_disk_exec_fill',stack='native_disk_exec_stack')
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
    return proof


def user_program(output, frozen, *, bad_magic=False, entry_offset=0x100):
    """Author the actual ELF after the boot images have become immutable."""
    assert time.monotonic_ns()>frozen
    output=Path(output);output.mkdir()
    nonce,token=secrets.randbits(64),secrets.randbits(64)
    random_data=secrets.token_bytes(256)
    template=USER_PROGRAM_TEMPLATE.read_text()
    body=template.split('user_page:\n',1)[1].split('    .fill 4096-(.-user_page),1,0xcc',1)[0]
    assert body.count('    syscall\n')==1 and body.count('    int $0x80\n')==1
    plan=b''.join(words(r['nr'],r['rdi'],r['rsi'],r['rdx'],r['r10'],
                  int.from_bytes(bytes([r['fill']])*8,'little')) for r in stimulus())
    (output/'syscall-plan.bin').write_bytes(plan)
    source=f'''/* Disk-only program generated after all boot variants are frozen. */
.set USER_CODE,{USER_CODE}
.set USER_RESULTS,{USER_RESULTS}
.set USER_DATA,{USER_DATA}
.set USER_SCRATCH,{USER_RESULTS+3584}
.set USER_COUNTER,{USER_RESULTS+4000}
.set COPY_BASE,{USER_BASE}
.set CALL_COUNT,22
.section .text,"ax",@progbits
.global _start,user_page,user_syscall,user_return,user_complete,user_complete_after
_start:
user_page:
    movabsq ${nonce},%rax
    movl $USER_DATA,%edi
    movl $32,%ecx
1:  rolq $7,%rax
    xorq (%rdi),%rax
    addq $8,%rdi
    loop 1b
    movq USER_DATA+512,%r8
    movq %r8,USER_DATA+544
    movq %rsp,USER_DATA+520
    movq 96(%rsp),%rsi
    movq %rsi,USER_DATA+528
    movq 32(%rsp),%rdx
    movq %rdx,USER_DATA+536
    xorq %rsi,%rax
    movq %rax,USER_DATA+512
    movabsq ${token},%rax
    movq %rax,USER_DATA+552
'''+body+'\n.section .note.GNU-stack,"",@progbits\n'
    source_path,obj,linked=output/'user.S',output/'user.o',output/'user-linked.elf'
    source_path.write_text(source);commands=[]
    fixtures.command(output,'assemble-user',['as','--64','-I',output,'-o',obj,source_path],commands)
    entry=USER_CODE+entry_offset
    fixtures.command(output,'link-user',['ld','-nostdlib','-z','noexecstack',
                     '-Ttext='+hex(entry),'--entry=_start','-o',linked,obj],commands)
    fixtures.command(output,'disassemble-user',['objdump','-dr',linked],commands)
    parsed=elf(linked.read_bytes());code=parsed['sections']['.text']['data']
    symbols={n:parsed['symbols'][n]['value'] for n in ('_start','user_page','user_syscall',
             'user_return','user_complete','user_complete_after')}
    assert symbols['_start']==symbols['user_page']==entry
    assert symbols['user_return']==symbols['user_syscall']+2
    assert code[symbols['user_syscall']-entry:symbols['user_return']-entry]==b'\x0f\x05'
    assert code[symbols['user_complete']-entry:symbols['user_complete_after']-entry]==b'\xcd\x80'
    assert entry_offset+len(code)<=4096
    image=bytearray(4352)
    image[:16]=b'\x7fELF\x02\x01\x01'+bytes(9)
    struct.pack_into('<HHIQQQIHHHHHH',image,16,2,62,1,entry,64,0,0,64,56,2,0,0,0)
    struct.pack_into('<IIQQQQQQ',image,64,1,5,0,USER_CODE,USER_CODE,entry_offset+len(code),4096,4096)
    struct.pack_into('<IIQQQQQQ',image,120,1,6,4096,USER_DATA,USER_DATA,256,4096,4096)
    image[entry_offset:entry_offset+len(code)]=code;image[4096:]=random_data
    if bad_magic:image[0]=0
    assert elf_oracle.reference(bytes(image))==(2 if bad_magic else 0)
    path=output/'init.elf';path.write_bytes(image)
    computed=nonce
    for word, in struct.iter_unpack('<Q',random_data):
        computed=((computed<<7)|(computed>>57))&MASK
        computed^=word
    computed^=entry
    result=dict(path=str(path),bytes=len(image),sha256=sha(bytes(image)),entry=entry,entry_offset=entry_offset,
        symbols=symbols,nonce=nonce,token=token,expected_hash=computed,data_sha256=sha(random_data),
        source=identity(source_path),object=identity(obj),linked=identity(linked),
        code_sha256=sha(code),code_bytes=len(code),code_file_bytes=entry_offset+len(code),
        user_stimulus_template=identity(USER_PROGRAM_TEMPLATE),syscall_plan=identity(output/'syscall-plan.bin'),
        initial_rsp=USER_RSP,created_after_kernel_freeze=True,created_monotonic_ns=time.monotonic_ns(),
        frozen_monotonic_ns=frozen,bad_magic=bad_magic,independent_elf_admission=2 if bad_magic else 0,
        one_syscall_instruction_site=True,completion_gate_is_linux_syscall=False,commands=commands)
    write_json(output/'program.json',result)
    return result


def executable_disk(output,program,block_size,frozen):
    fixture=vfs_fixtures.generate_image(output,block_size,128 if block_size==1024 else 256,1,
                block_count=IMAGE_BYTES//block_size,frozen_monotonic_ns=frozen)
    output=Path(output);disk=Path(fixture['image']);commands=[]
    debugfs,e2fsck=fixtures.executable('debugfs'),fixtures.executable('e2fsck')
    for label,operation in [('mkdir-bin','mkdir /bin'),
            ('write-init','write '+fixtures._quote(program['path'])+' /bin/init'),
            ('mode-init','set_inode_field /bin/init mode 0100755')]:
        fixtures.command(output,label,[debugfs,'-w','-R',operation,disk],commands)
    raw_stat=fixtures.command(output,'stat-init',[debugfs,'-R','stat /bin/init',disk],commands)
    metadata=fixtures.debugfs_metadata(raw_stat.decode(),block_size)
    dumped=output/'init-debugfs-dump.elf'
    fixtures.command(output,'dump-init',[debugfs,'-R','dump /bin/init '+fixtures._quote(dumped),disk],commands)
    assert dumped.read_bytes()==Path(program['path']).read_bytes()
    assert metadata[2]==program['bytes'] and metadata[1]==0o100755
    fixtures.command(output,'e2fsck-executable',[e2fsck,'-fn',disk],commands)
    # Confirm adding the executable did not modify either independently checked VFS file.
    for index,path in enumerate(('/vfs/alpha.bin','/vfs/beta.bin')):
        check=output/('after-init-vfs-'+str(index)+'.bin')
        fixtures.command(output,'after-init-vfs-'+str(index),[debugfs,'-R',
            'dump '+path+' '+fixtures._quote(check),disk],commands)
        assert check.read_bytes()==Path(fixture['files'][path]['payload_path']).read_bytes()
    fixture['metadata']['/bin/init']=metadata
    fixture['files']['/bin/init']=dict(payload_path=program['path'],size=program['bytes'],
                                     sha256=program['sha256'],metadata=metadata)
    fixture.update(image_sha256=sha(disk.read_bytes()),program=program,executable_commands=commands,
        manifest_scope='manifest.json is the pre-insertion VFS fixture; executable-fixture.json is the final disk authority')
    write_json(output/'executable-fixture.json',fixture)
    return fixture


def decode(trace,scenario=0):
    at=0
    def take(size):
        nonlocal at
        value=trace[at:at+size]
        assert len(value)==size,('short trace',at,size,len(trace))
        at+=size
        return value
    result={key:take(size) for key,size in (
        ('boot',512),('import_request',192),('initial_context',13536),('imported_context',13600),
        ('initial_code',4160),('initial_data',4160),('initial_stack',4160))}
    assert result['boot'][:8]==b'HXDEBT01'
    calls=[]
    for _ in range(0 if scenario else len(stimulus())):
        assert take(8)==b'HXDECAL1',('call record',at)
        calls.append({key:take(size) for key,size in CALL_FIELDS})
    assert take(8)==b'HXDEEND1',('final record',at)
    result.update(calls=calls)
    result.update({key:take(size) for key,size in (
        ('metadata',256),('user_results',4096),('completion_frame',160),
        ('final_context',13600),('final_import_request',192),('final_saved',192),
        ('descriptor',80),('final_user',8256),('stack_guards',192),
        ('device_context',320),('dma',DMA_BYTES+64),
        ('snapshot',IMAGE_BYTES+64),('page_tables',24576),
        ('exec_metadata',512),('exec_records',1536),
        ('elf_stat_request',128),('elf_read_request',128),('file_stat',128),
        ('elf_envelope',65640),('load_reply',96),('load_scratch',128),
        ('selector',80),('selector_snapshots',32),('plan_snapshots',80),
        ('fill_receipt',80),('fill_snapshots',32),('stack_request',104),
        ('stack_receipt',80),('initial_frame',224),('prepared_pages',12288),
        ('final_code',4160),('final_data',4160),('final_stack',4160))})
    assert at==len(trace),('trace trailing bytes',len(trace)-at)
    return result


def observe(trace,disk,fixture,variant,hardware_events,scenario=0):
    refusal=bool(scenario);missing=scenario==1
    data=decode(trace,scenario)
    symbols=variant['physical_binding']['symbols']
    all_wanted=expected_calls(fixture,symbols)
    wanted=[] if refusal else all_wanted
    initial_state=bytes(STATE_BYTES) if missing else all_wanted[0]['state_before']
    imported=initial_context(initial_state)
    packet=import_packet(missing).ljust(128,b'\xcc')
    header=struct.unpack('<64Q',data['boot'])
    assert header[1:7]==(1,scenario,IMAGE_BYTES,SECTORS,0,(-2)&MASK if missing else 0)
    assert header[7]==header[8]==header[10]==header[11]==symbols['boot_top']
    assert header[9]&0x600==0 and header[12]&0x600==0 and header[9]&2 and header[12]&2
    assert header[13:20]==(0x18,len(import_packet(missing)),STATE_BYTES,0,0,0,0)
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
    complete_rip=0 if refusal else fixture['program']['symbols']['user_complete_after']
    assert meta[20:26]==(len(wanted),len(wanted),len(wanted),0,0,0)
    assert meta[26:]==((0 if refusal else top),(0 if refusal else symbols['syscall_callback']),
                       top,complete_rip,symbols['syscall_stack'],meta[31])
    assert meta[31]&~0x60==symbols['user_data']|NX|7
    if refusal:
        assert meta[:12]==(0,)*12
        assert data['completion_frame']==bytes(160) and hardware_events==[]
    else:
        assert meta[:12]==(128,0,0,0x18,0,0,descriptor,0x3b,
                            0x30000800000000,0x47700,HIGH+symbols['native_syscall_capture'],0xd01)
        regs=dict(raw.SEEDS,rax=0xc0dec0dec0dec0de,rdi=len(wanted),rsi=USER_RESULTS,
                  rdx=len(wanted),rcx=0,r11=0x202,rsp=USER_RSP)
        complete=words(*(regs[n] for n in raw.RAW_ORDER),complete_rip,0x43,0x202,USER_RSP,0x3b)
        assert data['completion_frame']==complete,'full completion interrupt frame'
        assert len(hardware_events)==1,hardware_events
        event=hardware_events[0]
        assert (event['vector'],event['software'],event['cpl'],event['cs'],event['error'],event['rip'])==(
            128,True,3,0x43,0,fixture['program']['symbols']['user_complete'])
        assert event['cr2']==0 and event['cr3']==symbols['pml4'] and event['rflags']==0x202
        assert tuple(event['registers'][n] for n in raw.RAW_ORDER)==struct.unpack('<20Q',complete)[:15]
        assert event['registers']['rsp']==USER_RSP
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
    loading=observe_loader(data,fixture,variant,scenario)
    mapping=page_tables(data['page_tables'],symbols,variant['physical_binding'])
    count=len(wanted)
    return dict(**loading,native_snapshot_calls=1,native_import_calls=1,native_sector_reads=SECTORS,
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
        second_file_refusal_before_user_entry=missing,
        native_elf_format_refusal_before_user_entry=scenario==2,
        file_exec_composed=not refusal,execve_syscall_qualified=False,linux_exit_qualified=False)


def observe_loader(data,fixture,variant,scenario):
    symbols=variant['physical_binding']['symbols'];program=fixture['program']
    image=Path(program['path']).read_bytes()
    assert len(image)==program['bytes']==4352 and sha(image)==program['sha256']
    assert program['created_monotonic_ns']>program['frozen_monotonic_ns']
    positive=scenario==0;ran=scenario!=1
    metadata=struct.unpack('<64Q',data['exec_metadata'])
    assert data['exec_metadata'][:8]==b'HXDEEX01'
    assert metadata[1:6]==(1,scenario,len(image) if ran else 0,
                         program['entry'] if positive else 0,USER_RSP if positive else 0)
    counts=(2,1,2,2,1,1,0,2,8) if positive else ((2,1,0,0,0,0,2,0,3) if ran else (0,)*9)
    assert metadata[6:15]==counts,('actual loader call counts',metadata[6:15],counts)
    assert metadata[15]==0 and metadata[22:]==(0,)*42
    if positive:
        assert metadata[16:21]==(symbols['native_enter_user'],symbols['enter_call_site'],
             symbols['enter_call_return'],symbols['initial_frame'],symbols['boot_top'])
        assert metadata[21]&0x600==0 and metadata[21]&2
    else:
        assert metadata[16:22]==(0,)*6
    poison=b'\xa5'*4096
    for name in ('initial_code','initial_data','initial_stack'):
        guarded(data[name],poison,'before any ELF native calls: '+name)
    stat_packet=words(0,0,0,9)+b'/bin/init'+b'\xcc'*23
    read_packet=words(1,0,ELF_MAX,9)+b'/bin/init'+b'\xcc'*23
    guarded(data['elf_stat_request'],stat_packet,'immutable ext2 stat packet including suffix')
    guarded(data['elf_read_request'],read_packet,'immutable ext2 pread packet including suffix')
    expected_stat=words(*fixture['metadata']['/bin/init'])+b'\xa5'*16 if ran else b'\xa5'*64
    guarded(data['file_stat'],expected_stat,'complete stat output and untouched suffix')
    code_size=struct.unpack_from('<Q',image,96)[0]
    plans=[words(0,code_size,4096,0,0),words(4096,256,4096,0,0)]
    plan=plans[1] if positive else b'\xa5'*40
    payload=image+b'\xa5'*(ELF_MAX-len(image)) if ran else b'\xa5'*ELF_MAX
    guarded(data['elf_envelope'],plan+payload,'all ELF bytes and untouched 64KiB capacity suffix')
    load_reply=words(program['entry'],64,56,2) if positive else b'\xa5'*32
    guarded(data['load_reply'],load_reply,'native admission metadata32')
    guarded(data['load_scratch'],b'\xa5'*64,'admission scratch completely untouched')
    guarded(data['selector'],words(1,0) if positive else bytes(16),'final native selector')
    assert data['selector_snapshots']==(words(0,0,1,0) if positive else b'\xa5'*32)
    assert data['plan_snapshots']==(b''.join(plans) if positive else b'\xa5'*80)
    fill_receipt=b'\xa5'+bytes(15)
    guarded(data['fill_receipt'],fill_receipt if positive else b'\xa5'*16,'native page-fill receipt')
    assert data['fill_snapshots']==(fill_receipt*2 if positive else b'\xa5'*32)
    stack_request=words(USER_STACK,program['entry'] if positive else 0,USER_CODE+64,56,2)
    guarded(data['stack_request'],stack_request,'immutable native stack request')
    guarded(data['stack_receipt'],words(USER_RSP,128) if positive else b'\xa5'*16,'native stack receipt')
    entry_frame=bytes(120)+words(program['entry'],0x43,0x202,USER_RSP,0x3b) if positive else bytes(160)
    guarded(data['initial_frame'],entry_frame,'actual native CPL3 entry frame')
    if positive:
        prepared=[image[:4096],image[4096:]+bytes(3840),expected_stack(program['entry'])]
        final_data=bytearray(prepared[1]);final_stack=bytearray(prepared[2])
        struct.pack_into('<6Q',final_data,512,program['expected_hash'],USER_RSP,
                         program['entry'],USER_CODE+64,0,program['token'])
        struct.pack_into('<Q',final_stack,3960,0x202)
        final=[prepared[0],bytes(final_data),bytes(final_stack)]
    else:
        prepared=final=[poison]*3
    assert data['prepared_pages']==b''.join(prepared),'complete native-prepared code/data/stack'
    for name,value in zip(('final_code','final_data','final_stack'),final):
        guarded(data[name],value,'complete returned page: '+name)
    wanted=[]
    if ran:
        wanted=[('parser',1,1,48,(IMAGE_BASE,IMAGE_BYTES,symbols['exec_stat_request'],41,symbols['file_stat'],48)),
                ('parser',1,2,len(image),(IMAGE_BASE,IMAGE_BYTES,symbols['exec_read_request'],41,symbols['elf_file'],ELF_MAX)),
                ('load',2,1,0 if positive else 2,(symbols['elf_file'],len(image),symbols['load_reply'],32,symbols['load_scratch'],64))]
    if positive:
        for index,page in enumerate(('user_page','user_data')):
            wanted += [('plan',3,index+1,0,(symbols['elf_file'],len(image),symbols['selector'],16,symbols['elf_envelope'],40)),
                       ('fill',4,index+1,0,(symbols['elf_envelope'],len(image)+40,symbols['fill_receipt'],16,symbols[page],4096))]
        wanted += [('stack',5,1,0,(symbols['stack_request'],40,symbols['user_stack'],4096,symbols['stack_receipt'],16))]
    records=[]
    for index,(name,kind,ordinal,result,args) in enumerate(wanted):
        record=struct.unpack_from('<24Q',data['exec_records'],index*192)
        assert record[:6]==(kind,index,symbols['native_disk_exec_'+name],symbols[name+'_call_return'],
                            symbols['boot_top']-16,symbols['boot_top']-16)
        assert record[6]==result and record[7]&0x600==0 and record[7]&2
        assert record[8:14]==args,('actual loader arguments',name,record[8:14],args)
        assert record[14:20]==CALLEE and record[20:]==(ordinal,0,0,0)
        records.append(dict(index=index,name=name,ordinal=ordinal,result=result,args=list(args),raw=list(record)))
    assert data['exec_records'][len(wanted)*192:]==bytes((8-len(wanted))*192)
    if positive:
        actual_hash,actual_rsp,actual_entry,actual_phdr,bss_zero,actual_token=struct.unpack_from('<6Q',data['final_data'],32+512)
        assert (actual_hash,actual_rsp,actual_entry,actual_phdr,bss_zero,actual_token)==(
            program['expected_hash'],USER_RSP,program['entry'],USER_CODE+64,0,program['token'])
    return dict(native_exec_parser_calls=metadata[6],native_exec_admission_calls=metadata[7],
        native_exec_page_plan_calls=metadata[8],native_exec_page_fill_calls=metadata[9],
        native_exec_stack_calls=metadata[10],native_exec_entry_calls=metadata[11],
        actual_native_loader_calls=len(wanted),complete_exec_page_bytes_compared=9*4096,
        complete_exec_envelope_bytes_compared=ELF_MAX+40,
        actual_elf_file_bytes_compared=len(image) if ran else 0,
        native_metadata_entry_used_for_entry_frame=positive,
        native_stack_receipt_used_for_initial_rsp=positive,
        disk_code_data_nonce_and_auxv_proof=positive,
        loader_reply_and_scratch_unchanged_on_refusal=not positive,
        program_sha256=program['sha256'],program_entry=program['entry'],
        executable_origin='same virtio ext2 snapshot as both resident VFS files',
        no_user_instruction_embedded_in_boot=True,loader_calls=records,
        exec_metadata=list(metadata),bounded_two_segment_placement_policy=True,
        at_phdr_virtual_translation_in_assembly=True,
        dynamic_linker_qualified=False,execve_replacement_or_rollback_qualified=False)
