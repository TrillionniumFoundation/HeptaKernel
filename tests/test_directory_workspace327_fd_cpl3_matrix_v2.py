#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure matrix, source, snapshot and transport invariants; no native execution."""
from __future__ import annotations
import argparse,ast,copy,ctypes,hashlib,itertools,json,struct,sys,tempfile
from pathlib import Path
if not __debug__ or sys.flags.optimize:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
FORBIDDEN=[]
def audit(event,args):
    if event.startswith(('subprocess.','os.exec','os.spawn','os.fork')) or event in (
      'ctypes.dlopen','os.system','socket.connect','socket.__new__'):
        FORBIDDEN.append(event);raise AssertionError(('native/process/network forbidden in pure tests',event))
sys.addaudithook(audit)
import directory_workspace327_fd_cpl3_guest_v2_cases as cases
import directory_workspace327_fd_cpl3_guest_v2_support as support
import directory_workspace327_fd_cpl3_guest_v2_observer as observer
import directory_workspace327_fd_cpl3_guest_v2_transport as transport
import test_directory_workspace327_fd_cpl3_guest_v2 as driver
import test_directory_workspace327_fd_cpl3_transport_v1 as prior_tests
import default_task_domain_usercopy_plan_v1_cases as domains
import default_task_domain_paging_oracle as paging_contract
base=observer.base

def refused(function):
    try:function()
    except (AssertionError,ValueError,IndexError,KeyError):return
    raise AssertionError('invalid pure input accepted')

def matrix_models(catalog):
    whole=base.references()
    complete=base._private_module(cases.complete,reference=whole)
    public=base._private_module(cases.original,reference=whole,complete=complete)
    assert public.transaction_check.__code__ is cases.original.transaction_check.__code__
    assert complete._transaction_check.__code__ is cases.complete._transaction_check.__code__
    fixtures=[domains.fixture(task) for task in (0,1)]
    states=[]
    for fixture in fixtures:
        state=bytearray(fixture['bound']);state[65600:]=bytes(122880-65600)
        assert base.domain.admission(state[57344:57408],state)[0]==0
        states.append(bytes(state))
    addresses=tuple(base.word(states[t],41088+r*8) for t in (0,1) for r in range(6))
    assert len(set(addresses))==12
    frame_bytes=base.initialized_frames()
    initial={page:frame_bytes[index*4096:(index+1)*4096] for index,page in enumerate(addresses)}
    results=[]
    for case in catalog:
        contexts=list(states);pages=dict(initial)
        owner=base.fd_phase.seeded(case['canonical'],base.fd_phase.initial_payload())[:base.LOGICAL_BYTES]
        for entry,nr,descriptor,argument,count in case['setup']:
            requested=base.directory.request(owner,nr,descriptor,argument,count)
            code,owner,stage=base.directory.oracle(base.directory.EXPORTS[entry],case['image'],requested,
              contexts[1][base.SYSTEM_STAGE:base.SYSTEM_STAGE+4096],linear_return=len(case['payload']),
              linear_payload=case['payload'])
            assert code==(1 if entry==2 else 0)
            context=bytearray(contexts[1]);context[base.SYSTEM_STAGE:base.SYSTEM_STAGE+4096]=stage
            contexts[1]=bytes(context)
        context=bytearray(contexts[1]);context[base.SYSTEM_STAGE:base.SYSTEM_STAGE+4096]=b'\x3c'*4096
        contexts[1]=bytes(context)
        transactions=[];walked=[]
        for index,frame in enumerate(case['input_frames']):
            task=1 if index==0 else 0
            before=dict(pages)
            value=whole.drive(frame,case['image'],case['payload'],contexts[task],owner,pages)
            assert value['action']==0
            current=dict(raw=value['raw'],system=value['system'],owner=value['owner'],physical=value['pages'])
            transaction,records=public.transaction_check(case,index,frame,before,current,value['operations'])
            assert base.word(value['raw'],112)==case['expected_transactions'][index]['result']
            assert value['raw'][:112]==frame[:112] and value['raw'][120:]==frame[120:]
            contexts[task]=value['system'];owner=value['owner'];pages=value['pages']
            assert set(pages)==set(initial) and all(len(page)==4096 for page in pages.values())
            transactions.append(transaction);walked.extend(records)
        assert walked==case['expected_records']
        assert contexts[0][40960:57408]==states[0][40960:57408]
        assert contexts[1][40960:57408]==states[1][40960:57408]
        results.append(dict(name=case['name'],whole_calls=len(transactions),records=len(walked),
          results=[t['return_code'] for t in transactions],owner_sha256=base.sha(owner),
          original_public_function_code_objects=True,owner_v2_model_only=True))
    assert sum(row['whole_calls'] for row in results)==31
    return results

def transport_fixture(directory,snapshot):
    row,raw,context=prior_tests.fixture(directory)
    original=transport.original;run=directory/'pc'
    context['snapshot']=snapshot
    context['image']=directory/'boot32.elf'
    row['argv']=transport.canonical_argv(context['launcher'],context['image'],'pc',run)
    context['symbols'].update(multiboot_magic=0x8000,multiboot_info=0x8008,resident_end=0x5d6000,
      directory_image=cases.SNAPSHOT_ADDRESS,
      directory_image_end=cases.SNAPSHOT_ADDRESS+len(snapshot))
    for phase in ('initial','final'):
        target=run/(phase+'-snapshot.bin');target.write_bytes(snapshot)
        row[phase]['snapshot']=dict(path=str(target),bytes=len(snapshot),sha256=base.sha(snapshot))
        memory_path=Path(row[phase]['memory']['path']);memory=bytearray(memory_path.read_bytes())
        for task in (0,1):
            root=context['symbols']['images']+task*28672
            struct.pack_into('<Q',memory,root,(root+4096)|7)
            struct.pack_into('<Q',memory,root+4096,(root+8192)|7)
            for index in range(32,36):struct.pack_into('<Q',memory,root+8192+index*8,index*0x200000|0x83)
        struct.pack_into('<Q',memory,0x8000,0x2badb002)
        struct.pack_into('<Q',memory,0x8008,0x9500)
        commandline=(str(context['image'])+' ').encode()+b'\0'
        for offset,value in ((0,0x24f),(16,0x5d6000),(20,0),(24,0x5d6000),(48,0x9000),
          (64,0x5d6000+len(commandline))):
            struct.pack_into('<I',memory,0x9500+offset,value)
        memory[0x5d6000:0x5d6000+len(commandline)]=commandline
        memory[0x5d6000+len(commandline):0x5d6000+len(commandline)+5]=b'qemu\0'
        memory_path.write_bytes(memory)
    records=original.read_records(raw);combined=[];identifier=0;pending=None
    def add(kind,value):
        combined.append(dict(seq=len(combined),kind=kind,raw_hex=value.hex()))
    def wire(value):return (json.dumps(value,sort_keys=True)+'\n').encode()
    def snapshot_pair(phase):
        nonlocal identifier
        identifier+=1
        request=dict(execute='human-monitor-command',id=identifier,
          arguments={'command-line':f'pmemsave {cases.SNAPSHOT_ADDRESS:#x} {len(snapshot):#x} "{run/(phase+"-snapshot.bin")}"'})
        add('qmp-tx',wire(request));add('qmp-rx',wire({'return':'','id':identifier}))
    for record in records:
        kind=record['kind'];data=bytes.fromhex(record['raw_hex'])
        if kind=='phase' and data in (b'directory-run',b'quit'):
            snapshot_pair('initial' if data==b'directory-run' else 'final')
        if kind=='qmp-tx':
            value=original.decode_json(data);pending=value['id'];identifier+=1
            value['id']=identifier;data=wire(value)
        elif kind=='qmp-rx':
            value=original.decode_json(data)
            if 'id' in value:
                assert value['id']==pending;value['id']=identifier;data=wire(value);pending=None
        add(kind,data)
    assert identifier==35
    return row,original.encoded(combined),context

def elf_fixture(snapshot):
    raw=bytes(0x3000)+snapshot
    segments=[
      dict(type=1,flags=5,offset=0x1000,address=0x100000,physical=0x100000,file_bytes=4096,memory_bytes=4096,alignment=4096),
      dict(type=1,flags=6,offset=0,address=0x300000,physical=0x300000,file_bytes=0,memory_bytes=262144,alignment=4096),
      dict(type=1,flags=6,offset=0x2000,address=0x400000,physical=0x400000,file_bytes=4096,memory_bytes=0x1d6000,alignment=4096),
      dict(type=1,flags=4,offset=0x3000,address=0x4000000,physical=0x4000000,file_bytes=len(snapshot),memory_bytes=len(snapshot),alignment=4096)]
    sections={}
    for name,kind,flags,address,offset,size in (
      ('.text',1,6,0x100000,0x1000,2048),('.rodata',1,2,0x100800,0x1800,2048),
      ('.directory_stack',8,3,0x300000,0,262144),('.data',1,3,0x400000,0x2000,4096),
      ('.bss',8,3,0x401000,0x3000,0x1d5000),
      ('.directory_snapshot',1,2,0x4000000,0x3000,len(snapshot))):
        sections[name]=dict(type=kind,flags=flags,address=address,offset=offset,size=size,
          data=b'' if kind==8 else raw[offset:offset+size])
    symbols={name:{'value':value} for name,value in dict(directory_image=0x4000000,
      directory_image_end=0x4000000+len(snapshot),resident_end=0x5d6000,
      stack_bottom=0x401000,stack_top=0x411000,directory_stack_bottom=0x300000,directory_stack_top=0x340000).items()}
    return dict(kind=2,bits=64,sections=sections,segments=segments,symbols=symbols),raw


def projection_fixture(snapshot,unaligned=False):
    """Serialize a complete four-load ELF32 without an assembler or native loader."""
    parsed,initial=elf_fixture(snapshot)
    if unaligned:
        parsed['segments'][2]['memory_bytes']-=0x198
        parsed['sections']['.bss']['size']-=0x198
    raw=bytearray(initial)
    struct.pack_into('<3I',raw,0x1000,0x1badb002,3,(-0x1badb002-3)&0xffffffff)
    parsed['symbols']['_start']={'value':0x100100}
    entries=[dict(name=name,**value) for name,value in parsed['sections'].items()]
    names=['']+[row['name'] for row in entries]+['.shstrtab','.strtab','.symtab']
    shstr=bytearray(b'\0');name_at={}
    for name in names[1:]:name_at[name]=len(shstr);shstr.extend(name.encode()+b'\0')
    strings=bytearray(b'\0');symbols=bytearray(16)
    for name,row in parsed['symbols'].items():
        at=len(strings);strings.extend(name.encode()+b'\0')
        symbols.extend(struct.pack('<IIIBBH',at,row['value'],0,0x10,0,1 if name=='_start' else 0xfff1))
    extra=[]
    for name,kind,payload,alignment,entry_bytes in (
      ('.shstrtab',3,bytes(shstr),1,0),('.strtab',3,bytes(strings),1,0),
      ('.symtab',2,bytes(symbols),4,16)):
        while len(raw)%alignment:raw.append(0)
        offset=len(raw);raw.extend(payload)
        extra.append(dict(name=name,type=kind,flags=0,address=0,offset=offset,size=len(payload),
          alignment=alignment,entry_bytes=entry_bytes))
    while len(raw)%4:raw.append(0)
    shoff=len(raw);raw.extend(bytes(40))
    for row in entries+extra:
        is_symbols=row['name']=='.symtab'
        raw.extend(struct.pack('<10I',name_at[row['name']],row['type'],row['flags'],row['address'],
          row['offset'],row['size'],8 if is_symbols else 0,1 if is_symbols else 0,
          row.get('alignment',1),row.get('entry_bytes',0)))
    ident=b'\x7fELF\x01\x01\x01'+bytes(9)
    struct.pack_into('<16sHHIIIIIHHHHHH',raw,0,ident,2,3,1,0x100100,52,shoff,0,52,32,4,40,len(names),7)
    for index,row in enumerate(parsed['segments']):
        struct.pack_into('<8I',raw,52+index*32,row['type'],row['offset'],row['address'],row['physical'],
          row['file_bytes'],row['memory_bytes'],row['flags'],row['alignment'])
    return bytes(raw)


def mapping_bit_controls(memory,symbols,size):
    """All parent/leaf bits against the fixed native table-role contract."""
    transport.snapshot_mapping(memory,symbols,size)
    changed=bytearray(memory);result=[]
    for task in (0,1):
        root=symbols['images']+task*28672
        nodes=[('pml4',root,(5,)),('pdpt',root+4096,(5,))]
        nodes.extend((f'pd-{index}',root+8192+index*8,(5,6))
          for index in range(32,(cases.SNAPSHOT_ADDRESS+size+0x1fffff)//0x200000))
        for role,address,allowed in nodes:
            value=struct.unpack_from('<Q',memory,address)[0]
            accepted=[];rejected=[]
            for bit in range(64):
                struct.pack_into('<Q',changed,address,value^(1<<bit))
                if bit in allowed:
                    transport.snapshot_mapping(changed,symbols,size);accepted.append(bit)
                else:
                    refused(lambda:transport.snapshot_mapping(changed,symbols,size));rejected.append(bit)
                struct.pack_into('<Q',changed,address,value)
            assert tuple(accepted)==allowed
            assert len(accepted)+len(rejected)==64
            assert changed==memory
            result.append(dict(task=task,role=role,address=address,accepted_bits=accepted,
              rejected_bits=rejected,outer_hash_gate_used=False))
    return result

def checks():
    results=[]
    catalog=cases.catalog()
    assert tuple(row['name'] for row in catalog)==cases.NAMES
    assert [len(row['input_frames']) for row in catalog]==[2,2,2,2,3,3,4,3,4,6]
    assert sum(cases.metrics(row)['total_public_returns'] for row in catalog)==864
    assert sum(cases.metrics(row)['trace_records'] for row in catalog)==504
    assert len(catalog[0]['image'])==8388608 and max(map(lambda r:len(r['image']),catalog))==cases.SNAPSHOT_CAPACITY
    results.extend(('original-ten-case-identities','original-31-public-inputs-per-board',
      'twenty-guests-1728-public-returns','fixed-1008-complete-trace-events','complete-eight-mib-fixture'))
    for case in catalog:
        rows,captures=cases.schedule(case);metric=cases.metrics(case)
        assert len(rows)==metric['trace_records'] and len(captures)==metric['capture_entries']
        assert sum(row[0]==5 for row in rows)==len(case['input_frames'])
        assert sum(row[0]==4 for row in rows)==len(case['setup'])
        assert sum(row[0]==8 for row in rows)==sum(row[0]==9 for row in rows)==sum(row[0]==10 for row in rows)==8
        assert all(task in (0,1) for task,index in captures.values())
        assert cases.task_frames(case,1)+cases.task_frames(case,0)==case['input_frames']
        assert rows[-1]==(7,0,0,0,24,0,1)
        assert sum(row==(1,1,0,(-11)&cases.MASK,19,2,0) for row in rows)==1
        descriptor=cases.guest_inputs(case)['directory_case']
        assert struct.unpack('<8Q',descriptor)==(cases.MAGIC,2,case['index'],len(case['input_frames']),
          1,len(case['setup']),len(case['image']),0)
        assert len(cases.guest_inputs(case)['directory_setup'])==40*len(case['setup'])
        assert all('result' not in key for key in cases.guest_inputs(case))
    results.extend(('fixed-root1-to-root0-handoff','all-original-input-frames-retained',
      'eight-direct-terminal-controls-per-guest','wrong-root-lease-refusal-retained',
      'guest-inputs-have-no-expected-result','complete-input-descriptor-shape'))
    assert catalog[8]['setup'][2:]==((2,32,0,0,0),)
    assert base.word(catalog[2]['input_frames'][0],88)>0xffffffff
    assert base.word(catalog[9]['input_frames'][4],112)>0xffffffff
    results.extend(('shared-dup-open-description','full-u64-original-count','full-u64-syscall-number'))
    models=matrix_models(catalog)
    results.extend('owner-v2-original-model/'+row['name'] for row in models)
    source=support.source_contract()
    assert source['resident_fence']==0x5de000 and source['original_stack']==65536 and source['cpl3_stack']==262144
    assert source['original_eight_terminal_controls_retained']
    results.extend(('exact-c-source-derivation','original-resident-and-stack-fences'))
    contract=transport.derived_validate_source()[1]
    assert contract['exact_substitutions']==5 and contract['complete_qmp_commands']==35
    assert contract['complete_gdb_commands']==6
    results.append('original-transport-exact-five-substitutions')

    with tempfile.TemporaryDirectory(prefix='d3v2-') as directory_name:
        directory=Path(directory_name)
        inputs={key:directory/(key+'.bin') for key in (
          'directory_image','directory_canonical','directory_user0','directory_user1','directory_case','directory_setup')}
        expected=support.boot_source(inputs)
        for order in itertools.permutations(inputs):
            changed={key:inputs[key] for key in order}
            assert support.boot_source(changed)==expected
            saved=json.loads(json.dumps({key:str(path) for key,path in changed.items()},sort_keys=True))
            assert support.boot_source({key:Path(path) for key,path in saved.items()})==expected
        refused(lambda:support.boot_source(dict(inputs,unexpected=directory/'extra')))
        refused(lambda:support.boot_source({k:v for k,v in inputs.items() if k!='directory_case'}))
        assert expected.count('.pushsection .directory_snapshot,"a"')==1
        results.extend(('boot-all-720-orders','boot-json-roundtrip-all-720-orders',
          'boot-reject-extra-key','boot-reject-missing-key','snapshot-independent-assembly-section'))

        row,raw,context=transport_fixture(directory,catalog[0]['image'])
        proof=transport.validate(row,raw,**context)
        assert proof['qmp_commands']==35 and len(proof['gdb_commands'])==6
        assert proof['complete_snapshot_bytes']==8388608
        changes=transport.mutation_controls(row,raw,**context)
        assert len(changes)==33 and all(r['semantic_replay'] and not r['outer_hash_gate_used'] for r in changes)
        results.append('full-eight-mib-two-snapshot-protocol')
        results.extend('transport/'+r['name'] for r in changes)
        original=transport.original
        memory=Path(row['initial']['memory']['path']).read_bytes()
        proof=transport.snapshot_mapping(memory,context['symbols'],len(catalog[0]['image']))
        assert len(proof)==2 and all(len(r['supervisor_identity_entries'])==4 for r in proof)
        results.append('both-native-roots-four-supervisor-identity-leaves')
        bits=mapping_bit_controls(memory,context['symbols'],len(catalog[0]['image']))
        assert len(bits)==12
        assert sum(len(row['accepted_bits']) for row in bits)==20
        assert sum(len(row['rejected_bits']) for row in bits)==748
        assert all(row['accepted_bits']==[5] for row in bits if row['role'] in ('pml4','pdpt'))
        assert all(row['accepted_bits']==[5,6] for row in bits if row['role'].startswith('pd-'))
        results.extend('all-64-mapping-bits/'+str(row['task'])+'-'+row['role'] for row in bits)
        for task in (0,1):
            state=domains.fixture(task)['bound'];config=state[57344:57408]
            canonical=paging_contract.canonical_image(config,state);root=base.word(config,24)
            assert base.word(canonical,0)==(root+4096)|7
            assert base.word(canonical,4096)==(root+8192)|7
            assert all(base.word(canonical,8192+index*8)==index*0x200000|0x83 for index in range(32,36))
        results.append('original-independent-native-parent-and-leaf-roles')
        for field,mask in (('parent-dirty-bit',64),('parent-user-bit',4),('parent-write-bit',2)):
            altered=bytearray(memory);at=context['symbols']['images'];value=struct.unpack_from('<Q',altered,at)[0]
            struct.pack_into('<Q',altered,at,value^mask)
            refused(lambda:transport.snapshot_mapping(bytes(altered),context['symbols'],len(catalog[0]['image'])))
            results.append('snapshot-'+field)
        for phase in ('initial','final'):
            item=Path(row[phase]['snapshot']['path']);before=item.read_bytes();item.write_bytes(before[:-1])
            refused(lambda:transport.validate(row,raw,**context));item.write_bytes(before)
            results.append('complete-'+phase+'-snapshot-required')
        refused(lambda:transport.validate(row,raw+raw.splitlines(keepends=True)[-1],**context))
        results.append('new-protocol-trailing-record-refused')

    parsed,raw=elf_fixture(catalog[0]['image'])
    proof=support.snapshot_layout(parsed,raw,catalog[0])
    assert proof['loaded_segment']['flags']==4 and proof['all_load_segments_disjoint']
    assert proof['outside_both_task_arenas'] and not proof['hardware_readonly_snapshot_claimed']
    converted=copy.deepcopy(parsed);converted['bits']=32
    assert support.snapshot_layout(converted,raw,catalog[0])['elf_bits']==32
    results.extend(('snapshot-elf64-complete-load-binding','snapshot-elf32-complete-load-binding',
      'snapshot-readonly-segment-disjoint-from-both-arenas'))
    def layout_change(name,mutate):
        altered=copy.deepcopy(parsed);mutate(altered)
        refused(lambda:support.snapshot_layout(altered,raw,catalog[0]));results.append(name)
    layout_change('elf-snapshot-writable-segment',lambda value:value['segments'][-1].update(flags=6))
    layout_change('elf-snapshot-executable-segment',lambda value:value['segments'][-1].update(flags=5))
    layout_change('elf-snapshot-physical-alias',lambda value:value['segments'][-1].update(physical=0x2000000))
    layout_change('elf-snapshot-truncated-file-load',lambda value:value['segments'][-1].update(file_bytes=len(catalog[0]['image'])-1))
    layout_change('elf-snapshot-excess-memory-load',lambda value:value['segments'][-1].update(memory_bytes=len(catalog[0]['image'])+4096))
    layout_change('elf-overlapping-resident-segments',lambda value:value['segments'][1].update(address=0x100000,physical=0x100000))
    layout_change('elf-relaxed-resident-fence',lambda value:value['segments'][2].update(memory_bytes=0x1df000))
    layout_change('elf-relaxed-original-stack',lambda value:value['symbols']['stack_top'].update(value=0x421000))
    layout_change('elf-relaxed-cpl3-stack',lambda value:value['symbols']['directory_stack_top'].update(value=0x350000))
    layout_change('elf-inconsistent-section-offset',lambda value:value['sections']['.directory_snapshot'].update(offset=0x3001))
    layout_change('elf-guest-visible-snapshot-section',lambda value:value['sections']['.directory_snapshot'].update(flags=3))
    refused(lambda:support.snapshot_layout(parsed,raw[:-1],catalog[0]));results.append('elf-complete-last-snapshot-byte')
    complete=projection_fixture(catalog[0]['image'])
    boot,snapshot=support.load_projection_bytes(complete,catalog[0])
    partition=support.verify_projection_bytes(complete,boot,snapshot,catalog[0])
    assert partition['complete_original_load_partition']
    assert partition['no_added_load_bytes'] and partition['no_overlapping_load_bytes'] and partition['no_missing_load_bytes']
    assert partition['multiboot_kernel_high']==0x5d6000 and partition['expected_loader_metadata_address']==0x5d6000
    assert partition['original_high_segment_end']==0x4800000
    assert partition['boot_entry']==0x100100 and partition['snapshot_elf_entry']==0
    assert partition['snapshot_loader_cpu_num'] is None and partition['snapshot_loader_sets_pc'] is False
    assert {i for i,(a,b) in enumerate(zip(complete,boot,strict=True)) if a!=b}<=set(range(44,46))
    assert {i for i,(a,b) in enumerate(zip(complete,snapshot,strict=True)) if a!=b}<=set(range(24,32))|set(range(44,46))
    results.extend(('exact-three-plus-one-load-partition','all-original-load-payload-and-bss-preserved',
      'unchanged-multiboot-parser-metadata-range','snapshot-loader-does-not-set-pc',
      'projection-nonheader-file-bytes-unchanged'))
    unaligned=projection_fixture(catalog[0]['image'],unaligned=True)
    low,high=support.load_projection_bytes(unaligned,catalog[0])
    proof=support.verify_projection_bytes(unaligned,low,high,catalog[0])
    assert proof['multiboot_kernel_high']==0x5d5e68
    assert proof['expected_loader_metadata_address']==0x5d6000
    assert proof['complete_original_load_partition'] and proof['no_missing_load_bytes']
    results.extend(('unaligned-last-bss-load-preserved','qemu-page-aligns-metadata-to-resident-end'))
    changes=support.projection_controls(complete,boot,snapshot,catalog[0])
    assert len(changes)==14 and all(r['semantic_reconstruction'] and not r['outer_hash_gate_used'] for r in changes)
    results.extend('projection/'+r['name'] for r in changes)
    with tempfile.TemporaryDirectory(prefix='d3v2-projection-') as name:
        directory=Path(name);image=directory/'guest32.elf';low=directory/'boot32.elf';high=directory/'snapshot32.elf'
        for path,data in ((image,complete),(low,boot),(high,snapshot)):path.write_bytes(data)
        bound=support.projection_binding(image,low,high,catalog[0])
        assert bound['proof']==partition
        refused(lambda:support.projection_binding(low,image,high,catalog[0]))
        results.extend(('saved-projection-files-reconstruct-from-linked-ELF','projection-filename-substitution-refused'))
    for path in (ROOT/name for name in support.OWN if name.endswith('.py')):
        ast.parse(path.read_bytes(),filename=str(path))
    paths=support.paths()
    assert all(path.is_file() and path.is_relative_to(ROOT) for path in paths)
    assert set(ROOT/name for name in support.OWN)<=set(paths)
    results.extend(('all-new-python-ast','complete-static-import-source-closure'))
    assert driver.invocation_counts('FRESH_BUILD')['guest_executions']==20
    assert driver.invocation_counts('SAVED_READBACK')['guest_executions']==0
    assert driver.invocation_counts('SAVED_READBACK')['core_gate_compiler_processes']==1
    assert driver.invocation_counts('SAVED_READBACK')['native_gate_calls']==2
    assert driver.invocation_counts('FRESH_BUILD')['python_load_projection_files_created']==20
    assert driver.invocation_counts('FRESH_BUILD')['guest_snapshot_loader_devices']==20
    assert driver.invocation_counts('SAVED_READBACK')['python_load_projection_files_created']==0
    assert driver.invocation_counts('SAVED_READBACK')['guest_snapshot_loader_devices']==0
    assert not observer.same({'v':True},{'v':1}) and not observer.same({'v':1},{'v':1.0})
    results.extend(('fresh-saved-counts-distinguish-core-gates','strict-replay-json-types'))
    prior=prior_tests.checks(ROOT,ROOT/'tests/directory_workspace327_fd_cpl3_guest_v1_support.py')
    assert prior['checks_count']==33 and prior['status']=='PASS'
    results.extend('retained-v1/'+name for name in prior['checks'])
    assert not FORBIDDEN
    return dict(status='PASS',schema='heptakernel.directory327-fd-cpl3-matrix-python.v2',
      checks_count=len(results),checks=results,source_inputs=len(paths),models=models,
      compiler_invocations=0,native_subject_calls=0,guest_executions=0,forbidden_attempts=list(FORBIDDEN),
      pure_models_and_synthetic_transport_only=True,guest_qualification='NOT_RUN',
      predicted_fresh_guest_executions=20,predicted_whole_calls=62,predicted_normal_public_returns=1728,
      original_v1_transport_checks=33,full_linux_acceptance='HOLD')

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output',type=Path)
    args=parser.parse_args();report=checks()
    if args.output:
        args.output.mkdir(parents=True,exist_ok=False)
        (args.output/'report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(json.dumps(report,sort_keys=True))
if __name__=='__main__':main()
