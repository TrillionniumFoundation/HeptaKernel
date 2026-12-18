#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact ten-object physical shared-usercopy fixture and input-only oracle.

Original brk objects are verified in their actual source root. New planner and
transfer reports retain their own original roots; no report or module ROOT is
rebased. Only the separate fixture and its output directory are new.
"""
from __future__ import annotations
import hashlib,importlib,json,shutil,struct,sys,time
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('shared-v2 guest requires assertions')
ROOT=Path(__file__).resolve().parents[1]
ASM=ROOT/'tests/fixtures/guest_shared_usercopy_v2.S'
sys.path.insert(0,str(ROOT/'tests'))
import disk_init_brk_coordinator_guest_support as previous
PAGE=4096;MASK=(1<<64)-1;NX=1<<63
OWNER_BASE=0x280000;OWNER_BYTES=65600;CONTEXT_BYTES=40960
POOL_OFFSET=40960;CLAIM_OFFSET=53312
PAGING_BASE=0x200000;PAGING_BYTES=24576
REQUEST_BASE=0x2a0000;PLAN_BASE=0x2b0000;STAGE_BASE=0x2c0000
KERNEL_STACK_BASE=0x300000;KERNEL_STACK_BYTES=65536
KERNEL_STACK_TOP=KERNEL_STACK_BASE+KERNEL_STACK_BYTES
POOL_BASE=0xc01000;POOL_BYTES=32*PAGE
HEAP=0x40008000;HEAP_END=0x40048000;ANON=0x40200000
SENTINELS=(0x1032547698badcfe,0x0123456789abcdef,0xfedcba9876543210,
           0x8877665544332211,0x55aa55aa55aa55aa,0xaa55aa55aa55aa55)
ROOT_SIZES={'owner':OWNER_BYTES+64,'paging':PAGING_BYTES,'pool':POOL_BYTES+64,
            'request':128,'plan':256,'stage':4160,'stack':KERNEL_STACK_BYTES}
RECORD_BYTES=160+sum(ROOT_SIZES.values())
EXPORTS=('native_disk_init_brk_attach','native_disk_init_brk_syscall',
         'native_disk_init_shared_usercopy_plan','native_disk_init_usercopy')
LINKER='''OUTPUT_FORMAT(elf64-x86-64)
ENTRY(_start)
SECTIONS {
 . = 0x100000;
 .multiboot : { *(.multiboot) }
 .boot ALIGN(16) : { *(.boot) }
 .text ALIGN(16) : SUBALIGN(1) { *(.text) }
 .hia.abi ALIGN(8) : SUBALIGN(1) { *(.hia.abi) }
 .hia.vabi ALIGN(8) : SUBALIGN(1) { *(.hia.vabi) }
 .bootdata ALIGN(16) : { *(.bootdata) }
 ASSERT(. <= 0x200000, "code exceeds identity reservation")
 .paging 0x200000 (NOLOAD) : { *(.paging) }
 .owner 0x27ffe0 : { *(.owner) }
 .request 0x29ffe0 : { *(.request) }
 .plan 0x2affe0 : { *(.plan) }
 .stage 0x2bffe0 : { *(.stage) }
 .kernel_stack 0x300000 (NOLOAD) : { *(.kernel_stack) }
 /DISCARD/ : { *(.note.GNU-stack) *(.comment) }
}
'''
sha=previous.sha;identity=previous.identity;save=previous.save
get=previous.u64;put=previous.put64;equal=previous.bytes_equal

def load(brk_report,components_report):
    native,reference,built=previous.load(brk_report)
    origin=Path(native.__file__).resolve().parents[1]
    planner=importlib.import_module('disk_init_shared_usercopy_plan_build_support')
    transfer=importlib.import_module('disk_init_shared_usercopy_transfer_build_support')
    oracle=importlib.import_module('test_disk_init_shared_usercopy_plan')
    for module in (planner,transfer,oracle):
        assert Path(module.__file__).resolve().parents[1]==origin
    receipt=json.loads(Path(components_report).read_bytes())
    assert receipt['status']=='TWO_NEW_NATIVE_OBJECTS_COMPILED_AND_ORIGINAL_EIGHT_VERIFIED'
    assert receipt['original_brk_native_report']['sha256']==identity(brk_report)['sha256']
    ppath=Path(receipt['planner_report']['path']);tpath=Path(receipt['transfer_report']['path'])
    for path,row in ((ppath,receipt['planner_report']),(tpath,receipt['transfer_report'])):
        assert all(identity(path)[k]==row[k] for k in ('path','bytes','sha256'))
    plan=json.loads(ppath.read_bytes());terminal=json.loads(tpath.read_bytes())
    planner.verify(plan);transfer.verify(terminal)
    components=native._load_components(built)
    rows=native._rows(components,built['zero'],built['caller'])
    assert plan['objects']['ownership']==components['combined']['objects']['ownership']
    rows['shared_plan']=plan['objects']['plan'];rows['shared_transfer']=terminal['caller']
    assert len(rows)==10
    return dict(native=native,reference=reference,built=built,planner=planner,transfer=transfer,
                oracle=oracle,plan=plan,terminal=terminal,rows=rows,origin=origin,
                brk_report=Path(brk_report).resolve(),components_report=Path(components_report).resolve())

def sources(env):
    paths={Path(__file__).resolve(),ASM,ROOT/'tests/test_guest_shared_usercopy_v2.py',
           Path(previous.__file__).resolve(),previous.ASM,ROOT/'tests/test_guest_brk_coordinator_qemu.py'}
    for name in ('native','reference','planner','transfer'):
        paths.update(env[name].source_paths())
    paths.add(Path(env['oracle'].__file__).resolve())
    return {str(p):identity(p) for p in sorted(paths)}

def commands(scope):
    rows=[]
    def add(name,op,a=0,b=0,c=0):rows.append(dict(name=name,words=[op,a,b,c,0,0,0,0]))
    add('real-v2-attach',0)
    if scope=='heap-stale':
        add('real-heap-one-byte-growth',1,HEAP+1)
        add('write-pattern',5,0x5a)
        add('heap-copyout-beyond-byte-break',2,1,HEAP+3,31)
        add('clear-stage',5,0)
        add('heap-copyin-roundtrip',2,0,HEAP+3,31)
        add('plan-before-byte-only-brk',3,1,HEAP+17,17)
        add('byte-only-brk',1,HEAP+127)
        add('old-plan-valid-after-byte-only-brk',4)
        add('plan-before-same-frame-release',3,1,HEAP+17,17)
        add('real-release',1,HEAP)
        add('real-same-frame-reissue',1,HEAP+1)
        add('same-frame-stale-plan-refused',4)
        add('fresh-plan-sees-cleared-reissue',2,0,HEAP+17,17)
        add('initial-plan-before-heap-epoch-change',3,0,0x40004000,32)
        add('real-second-heap-page',1,HEAP+PAGE+1)
        add('global-stale-initial-plan-refused',4)
        add('cross-page-stage',5,0x27)
        add('cross-page-plan',3,1,HEAP+PAGE-7,31)
        add('second-heap-PTE-refusal-fixture',6,1,20480+9*8,2)
        add('second-segment-refused-before-first-write',4)
        add('restore-second-heap-PTE',6,1,20480+9*8,2)
        add('same-cross-page-plan-after-restoration',4)
        add('cross-page-copyin-roundtrip',2,0,HEAP+PAGE-7,31)
    elif scope=='initial-anonymous':
        add('initial-pattern',5,0x81)
        add('initial-cross-page-copyout',2,1,0x40004ffb,37)
        add('initial-cross-page-copyin',2,0,0x40004ffb,37)
        add('read-only-code-copyout-empty',2,1,0x40000003,29)
        add('code-copyin',2,0,0x40000003,29)
        add('initial-hole-partial-prefix',2,1,0x40002ffb,37)
        add('anonymous-first-copyout',2,1,ANON+11,43)
        add('anonymous-first-copyin',2,0,ANON+11,43)
        add('anonymous-hole-partial-prefix',2,1,ANON+PAGE-7,31)
        add('anonymous-second-retained-copyout',2,1,ANON+2*PAGE+9,41)
        add('anonymous-second-retained-copyin',2,0,ANON+2*PAGE+9,41)
        add('zero-count-ignores-address',2,1,MASK,0)
        add('positive-invalid-address-no-plan-write',3,0,MASK,1)
        add('restore-admitted-plan',3,1,ANON+2*PAGE+9,41)
        add('anonymous-PTE-permission-fixture',6,0,36864+2*8,2)
        add('anonymous-selected-PTE-refusal',4)
        add('restore-anonymous-PTE',6,0,36864+2*8,2)
        add('restored-anonymous-transfer',4)
        add('bad-plan-magic-fixture',6,2,0,1)
        add('bad-plan-magic-refusal',4)
        add('restore-plan-magic',6,2,0,1)
        add('real-heap-growth-changes-shared-epoch',1,HEAP+1)
        add('global-stale-anonymous-plan-refused',4)
    else:raise AssertionError(scope)
    assert rows[0]['words'][0]==0 and len({r['name'] for r in rows})==len(rows)
    for r in rows:
        op,a,b,c,*zero=r['words'];assert not any(zero)
        if op==6:assert a in (0,1,2,3) and b%8==0 and b+8<=(OWNER_BYTES,PAGING_BYTES,192,64)[a]
    return rows

def initial(env):
    f=previous.fixture(env['reference'],'retained-anon')
    owner=bytearray(f['owner'])
    owner[53248:53312]=struct.pack('<8Q',3,0x100000,get(owner,24),PAGING_BASE,0,0,0,0x340000)
    return bytes(owner)

def pattern(seed):return bytes((seed+37*i)&255 for i in range(PAGE))

def native_binding(env,linked):
    n=env['native'];order=[*n.OBJECT_ORDER,'shared_plan','shared_transfer']
    payloads=[Path(env['rows'][name]['path']).read_bytes() for name in order]
    assert [sha(b) for b in payloads]==[env['rows'][name]['object_sha256'] for name in order]
    final=n.elf(Path(linked).read_bytes())
    text=n.caller_support.linked_object_bindings(payloads,linked)
    assert len(text)==10
    typed=n.vm_contract.linked_binding(payloads[7],linked,imports=n.IMPORTS,exports=n.EXPORTS)
    ordinary=[r for name in n.ORDINARY_ORDER for r in n.abi_records(Path(env['rows'][name]['path']))]
    original_providers=n.vm_contract.bind_ordinary_providers(
        n.vm_contract.inspect_object(payloads[7],imports=n.IMPORTS,exports=n.EXPORTS),ordinary)
    assert len(original_providers)==6
    planner_paths=[env['rows']['combined']['path'],env['rows']['shared_plan']['path']]
    plan_closure=env['planner'].closure(planner_paths)
    plan_binding=env['planner'].linked_bindings([Path(p).read_bytes() for p in planner_paths],linked)
    terminal=env['transfer'].text_binding(env['rows']['shared_transfer'],linked)
    expected_abi=b''.join(n.elf(raw)['sections'].get('.hia.abi',dict(data=b''))['data'] for raw in payloads)
    assert final['sections']['.hia.abi']['data']==expected_abi
    assert final['sections']['.hia.vabi']['data']==n.elf(payloads[7])['sections']['.hia.vabi']['data']
    expected_exports={r['name'] for r in ordinary}|set(n.vm_contract.TERMINALS)|set(n.EXPORTS)|set(EXPORTS[2:])
    assert {name for name,r in final['symbols'].items() if r['info']==18 and r['section']!=0}==expected_exports
    assert not any(r['section']==0 and r['info'] in (16,18) and name for name,r in final['symbols'].items())
    assert {name for name in final['sections'] if name.startswith('.hia.')}=={'.hia.abi','.hia.vabi'}
    return dict(object_order=order,object_sha256=[sha(b) for b in payloads],complete_text=text,
        original_vm_contract=typed,original_provider_bindings=original_providers,
        shared_planner_closure=plan_closure,shared_planner_text=plan_binding,shared_transfer_text=terminal,
        all_ten_objects_and_metadata_bound=True,original_eight_objects_unchanged=True,
        combined_guard_deduplicated_by_exact_object_identity=True)

def architecture_binding(env,obj,linked):
    n=env['native'];original=n.elf(Path(obj).read_bytes());final=n.elf(Path(linked).read_bytes())
    assert not any(r['info']==18 for r in original['symbols'].values())
    assert not any(k.startswith('.hia.') for k in original['sections'])
    allowed={'.multiboot','.boot','.bootdata','.owner','.paging','.request','.plan','.stage','.kernel_stack'}
    sections={k:r for k,r in original['sections'].items() if r['flags']&2 and r['size']}
    assert set(sections)==allowed
    by_index={r['index']:k for k,r in original['sections'].items()};result={}
    for name,row in sections.items():
        target=final['sections'][name]
        assert all(target[k]==row[k] for k in ('size','type','flags'))
        changes=[]
        if row['type']!=8:
            expected=bytearray(row['data']);rela=original['sections'].get('.rela'+name,dict(data=b'',size=0))
            for at in range(0,rela['size'],24):
                offset,info,addend=struct.unpack_from('<QQq',rela['data'],at)
                sym=original['records'][info>>32];kind=info&0xffffffff
                if sym['section']==0:
                    assert sym['name'] in EXPORTS
                    value=final['symbols'][sym['name']]['value']
                elif sym['section']==0xfff1:value=sym['value']
                else:value=final['sections'][by_index[sym['section']]]['address']+sym['value']
                if kind in (2,4):
                    value+=addend-target['address']-offset;assert -(1<<31)<=value<(1<<31);code=struct.pack('<i',value)
                elif kind==1:code=struct.pack('<Q',value+addend)
                elif kind==10:
                    value+=addend;assert 0<=value<(1<<32);code=struct.pack('<I',value)
                elif kind==11:
                    value+=addend;assert -(1<<31)<=value<(1<<31);code=struct.pack('<i',value)
                else:raise AssertionError(('architecture relocation',kind,name))
                assert 0<=offset<=len(expected)-len(code)
                expected[offset:offset+len(code)]=code
                changes.append(dict(offset=offset,kind=kind,symbol=sym['name'],addend=addend,value=value))
            equal(target['data'],bytes(expected),'architecture:'+name)
        result[name]=dict(address=target['address'],bytes=target['size'],type=target['type'],
            sha256=sha(b'' if target['type']==8 else target['data']),relocations=changes)
    assert {k for k,r in final['sections'].items() if r['flags']&2 and r['size']}==allowed|{'.text'}
    return dict(object=identity(obj),sections=result,all_architecture_text_bound=True,
                only_declared_relocations_changed=True,architecture_has_no_HIA_policy_exports=True)

def stack_binding(env,linked):
    n=env['native'];image=n.elf(Path(linked).read_bytes());sym={k:r['value'] for k,r in image['symbols'].items()}
    decoder=Path(shutil.which('objdump')).resolve();before=identity(decoder)
    text=image['sections']['.text'];boot=image['sections']['.boot'];lo,hi=sym['measured_start'],sym['measured_end']
    instructions=n.stack.decode(text['data'],text['address'],decoder)
    instructions.update(n.stack.decode(boot['data'][lo-boot['address']:hi-boot['address']],lo,decoder))
    ranges=[(text['address'],text['address']+text['size']),(lo,hi)]
    analyzer=n.stack.Analyzer(instructions,ranges,sym,-1,KERNEL_STACK_BYTES)
    names=('invoke_attach','invoke_brk','invoke_plan','invoke_transfer','invoke_copy','fill_stage','corrupt_word','capture_and_emit')
    measured={k:analyzer.function(sym[k]) for k in names}
    maximum=max(r['bytes']+8 for r in measured.values());policy=n.stack.load_policy()
    required=maximum*policy['minimum_capacity_multiple']+policy['additional_reserve_bytes']
    assert required<=KERNEL_STACK_BYTES and identity(decoder)==before
    for stem,export in zip(('attach','brk','planner','transfer'),EXPORTS):
        start,end=sym[stem+'_native_call'],sym[stem+'_native_return']
        ins=instructions[start]
        assert end==ins.following and ins.operation=='call' and n.stack.direct_target(ins)==sym[export]
    return dict(decoder=before,checker=identity(Path(n.stack.__file__)),policy=identity(n.stack.POLICY),
        entries=measured,maximum_with_outer_return_bytes=maximum,required_stack_bytes=required,
        fixed_stack_bytes=KERNEL_STACK_BYTES,all_ten_object_transitive_calls_measured=True,
        actual_default_syscall_glue_proved=False,reachable_functions=len(analyzer.functions),
        reachable_instructions=len(analyzer.decoded_reachable))

def build(output,env,scope):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    r=dict(schema='heptakernel.shared-usercopy-v2-physical-program.v1',status='FAIL',scope=scope,output=str(output))
    try:
        rows=commands(scope);owner=initial(env)
        payload=b''.join(struct.pack('<8Q',*row['words']) for row in rows)
        layout={k:globals()[k] for k in ('PAGING_BASE','PAGING_BYTES','OWNER_BASE','OWNER_BYTES','CONTEXT_BYTES',
            'POOL_OFFSET','CLAIM_OFFSET','REQUEST_BASE','PLAN_BASE','STAGE_BASE','KERNEL_STACK_BASE',
            'KERNEL_STACK_BYTES','KERNEL_STACK_TOP','POOL_BASE','POOL_BYTES','HEAP_END')}
        layout.update(COMMAND_COUNT=len(rows),ROOT_COUNT=len(ROOT_SIZES))
        for name,data in (('owner.bin',owner),('commands.bin',payload),('stage.bin',pattern(0x41)),('guest.S',ASM.read_bytes()),
                          ('guest.ld',LINKER.encode()),('layout.inc',''.join('.equ %s,%d\n'%(k,v) for k,v in layout.items()).encode())):
            (output/name).write_bytes(data)
        tools={k:Path(shutil.which(k)).resolve() for k in ('cc','ld','objcopy','objdump')}
        r['tools']={k:identity(p) for k,p in tools.items()};r['commands']=[]
        r['commands'].append(previous.run_command(output,'assemble',[tools['cc'],'-m64','-c','-nostdlib','-fno-pie','-I',output,output/'guest.S','-o',output/'guest.o']))
        order=[*env['native'].OBJECT_ORDER,'shared_plan','shared_transfer']
        paths=[env['rows'][k]['path'] for k in order];hashes=[env['rows'][k]['object_sha256'] for k in order]
        with env['native'].sealed_objects(paths,hashes) as snap:
            r['commands'].append(previous.run_command(output,'link',[tools['ld'],'--no-undefined','--build-id=none','-z','noexecstack','-T',output/'guest.ld','-o',output/'guest64.elf',output/'guest.o',*snap['paths']],pass_fds=snap['descriptors']))
            env['native'].native.verify_originals(paths,snap['payloads'])
            r['sealed_object_sha256']=snap['sha256'];r['seal_masks']=snap['seals']
        r['commands'].append(previous.run_command(output,'convert',[tools['objcopy'],'-O','elf32-i386',output/'guest64.elf',output/'guest32.elf']))
        r.update(status='BUILT',plan=rows,inputs={k:identity(output/k) for k in ('owner.bin','commands.bin','stage.bin','guest.S','guest.ld','layout.inc')},
            native_binding=native_binding(env,output/'guest64.elf'),architecture_binding=architecture_binding(env,output/'guest.o',output/'guest64.elf'),
            loader_projection=previous.loader_projection(env['native'],output/'guest64.elf',output/'guest32.elf'),stack=stack_binding(env,output/'guest64.elf'),
            guest_executions=0,physical_behavior_qualified=False,full_linux_acceptance='HOLD')
    except BaseException as e:r.update(status='FAIL',error=repr(e));raise
    finally:save(output/'build-report.json',r)
    return r

def verify_program(env,r):
    assert r['status']=='BUILT' and r['schema']=='heptakernel.shared-usercopy-v2-physical-program.v1'
    out=Path(r['output']);assert r['plan']==commands(r['scope'])
    expected={'owner.bin':initial(env),'commands.bin':b''.join(struct.pack('<8Q',*row['words']) for row in r['plan']),
              'stage.bin':pattern(0x41),'guest.S':ASM.read_bytes(),'guest.ld':LINKER.encode()}
    for name,data in expected.items():equal((out/name).read_bytes(),data,name)
    for name,row in r['inputs'].items():assert identity(out/name)==row
    for row in r['tools'].values():assert identity(row['path'])==row
    assert r['native_binding']==native_binding(env,out/'guest64.elf')
    assert r['architecture_binding']==architecture_binding(env,out/'guest.o',out/'guest64.elf')
    assert r['loader_projection']==previous.loader_projection(env['native'],out/'guest64.elf',out/'guest32.elf')
    assert r['stack']==stack_binding(env,out/'guest64.elf')
    for row in r['commands']:
        assert row['returncode']==0
        for stream in ('stdout','stderr'):assert identity(row[stream]['path'])==row[stream]
    return r

def parse(raw,rows):
    assert len(raw)==2*len(rows)*RECORD_BYTES+8 and raw[-8:]==b'HKUCV2OK',('trace-size',len(raw),len(rows),RECORD_BYTES)
    records=[]
    for i in range(2*len(rows)):
        at=i*RECORD_BYTES;header=struct.unpack_from('<20Q',raw,at)
        assert raw[at:at+8]==b'HKUCV2G1';at+=160;roots={}
        for name,size in ROOT_SIZES.items():roots[name]=raw[at:at+size];at+=size
        records.append(dict(header=header,roots=roots))
    return records

def expected_terminal(env,owner,paging,plan,stage,pool):
    oracle=env['oracle']
    if get(plan,0)!=oracle.PLAN_MAGIC or get(plan,8)!=2 or get(plan,16)>1 or get(plan,32)>PAGE:return -22
    state=oracle.owner_model(owner)
    if state is None or get(plan,56)!=state['generation']:return -5
    desired=oracle.model(oracle.request(get(plan,24),get(plan,32),get(plan,16)),owner,bytes(192))
    if desired['status'] or desired['output']!=bytes(plan):return -5
    for va,frame,offset,count,prefix,kind,index,wanted in desired['segments']:
        actual=get(owner,32768+get(owner,280)*PAGE+index*8) if kind==1 else get(paging,20480+(va-0x40000000)//PAGE*8)
        if actual&~0x60!=wanted:return -5
        assert POOL_BASE<=frame<frame+PAGE<=POOL_BASE+POOL_BYTES
    for va,frame,offset,count,prefix,kind,index,wanted in desired['segments']:
        at=frame-POOL_BASE+offset
        if get(plan,16):pool[at:at+count]=stage[prefix:prefix+count]
        else:stage[prefix:prefix+count]=pool[at:at+count]
    return desired['prefix']

def observe(env,program,raw):
    rows=commands(program['scope']);records=parse(raw,rows);ref=env['reference'];oracle=env['oracle']
    owner=bytearray(initial(env));paging=previous.initial_paging(ref,owner)
    pool=bytearray(b'\xa5'*POOL_BYTES)
    for frame in struct.unpack_from('<6Q',owner,CLAIM_OFFSET+128):pool[frame-POOL_BASE:frame-POOL_BASE+PAGE]=bytes(PAGE)
    request=bytearray(64);plan=bytearray(b'\x35'*192);stage=bytearray(pattern(0x41))
    counts=[0,0,0,0];returns=[];transactions=[];checked=0;peak=0;state_marks={}
    maximum=program['stack']['maximum_with_outer_return_bytes']
    def check(rec,index,phase,op,statuses):
        nonlocal checked,peak
        h=rec['header'];assert h[1:4]==(index,phase,op)
        assert h[4:7]==tuple(v&MASK for v in statuses),('return',index,phase,h[4:7],statuses)
        assert h[7]==KERNEL_STACK_TOP and h[8]==PAGING_BASE and h[9]&0x600==0
        assert h[10:16]==SENTINELS and h[16:20]==tuple(counts)
        expected={'owner':b'\xa1'*32+bytes(owner)+b'\xa1'*32,'paging':bytes(paging),
            'pool':b'\xa5'*32+bytes(pool)+b'\xa5'*32,'request':b'\x93'*32+bytes(request)+b'\x93'*32,
            'plan':b'\xb7'*32+bytes(plan)+b'\xb7'*32,'stage':b'\x69'*32+bytes(stage)+b'\x69'*32}
        for name,wanted in expected.items():
            actual=rec['roots'][name]
            if name=='owner':
                normalized=previous.normalize_owner(actual[32:-32],owner)
                actual=actual[:32]+normalized+actual[-32:]
            elif name=='paging':actual=previous.normalize_paging(actual,paging)
            equal(actual,wanted,'step-%d-%d:%s'%(index,phase,name));checked+=len(actual)
        stack=rec['roots']['stack'];changed=[i for i,v in enumerate(stack) if v!=0xcc]
        extent=KERNEL_STACK_BYTES-min(changed) if changed else 0
        assert extent<=maximum and stack[:PAGE]==b'\xcc'*PAGE,('stack',index,extent,maximum)
        peak=max(peak,extent)
    for index,row in enumerate(rows):
        op,a,b,c,*_=row['words'];statuses=[MASK,MASK,MASK]
        check(records[2*index],index,0,op,statuses)
        before_pool=bytes(pool);before_stage=bytes(stage);before_owner=bytes(owner);before_paging=bytes(paging)
        if op==0:
            result=ref.attach(ref.RANGES,bytes(owner),HEAP_END);owner[:]=result['owner'];statuses[2]=result['status'];counts[2]+=1
            assert result['status']==0
        elif op==1:
            owner[:CONTEXT_BYTES]=ref.request(bytes(owner[:CONTEXT_BYTES]),a)
            result=ref.transition(bytes(owner[POOL_OFFSET:POOL_OFFSET+12288]),bytes(owner[CLAIM_OFFSET:CLAIM_OFFSET+12288]),bytes(owner[:CONTEXT_BYTES]),allow_physical=True)
            owner[:CONTEXT_BYTES]=result['context'];statuses[2]=result['status'];counts[3]+=1
            for frame in result['zero_frames']:pool[frame-POOL_BASE:frame-POOL_BASE+PAGE]=bytes(PAGE)
            if result['physical_transition']:
                fragment=result['expected_heap_pte_fragment'];assert len(fragment)==PAGE
                paging[20480+64:20480+576]=fragment[64:576]
                transactions.append(dict(step=index,zero_frames=result['zero_frames'],released_frames=result['released_frames']))
        elif op in (2,3):
            request[:]=oracle.request(b,c,a);result=oracle.model(bytes(request),bytes(owner),bytes(plan))
            statuses[0]=result['status'];plan[:]=result['output'];counts[0]+=1
            if op==2 and statuses[0]==0:
                statuses[1]=expected_terminal(env,owner,paging,plan,stage,pool);counts[1]+=1
        elif op==4:statuses[1]=expected_terminal(env,owner,paging,plan,stage,pool);counts[1]+=1
        elif op==5:stage[:]=pattern(a)
        elif op==6:
            target=(owner,paging,plan,request)[a];put(target,b,get(target,b)^c)
        else:raise AssertionError(op)
        check(records[2*index+1],index,1,op,statuses)
        if statuses[1] not in (MASK,) and statuses[1]<0:
            assert bytes(pool)==before_pool and bytes(stage)==before_stage and bytes(owner)==before_owner and bytes(paging)==before_paging
            returns.append(dict(step=index,name=row['name'],status=statuses[1],all_physical_stage_owner_paging_bytes_unchanged=True))
        elif statuses[1]!=MASK:returns.append(dict(step=index,name=row['name'],status=statuses[1]))
        if row['name'] in ('plan-before-same-frame-release','real-same-frame-reissue','plan-before-byte-only-brk','byte-only-brk'):
            state_marks[row['name']]=dict(frame=get(owner,8768),mapping_epoch=get(owner,360),byte_epoch=get(owner,768))
    if program['scope']=='heap-stale':
        old,new=(state_marks[n] for n in ('plan-before-same-frame-release','real-same-frame-reissue'))
        assert old['frame']==new['frame'] and old['mapping_epoch']<new['mapping_epoch']
        old,new=(state_marks[n] for n in ('plan-before-byte-only-brk','byte-only-brk'))
        assert old['frame']==new['frame'] and old['mapping_epoch']==new['mapping_epoch'] and old['byte_epoch']<new['byte_epoch']
        assert {r['name']:r['status'] for r in returns if r['status']<0}=={
            'same-frame-stale-plan-refused':-5,'global-stale-initial-plan-refused':-5,'second-segment-refused-before-first-write':-5}
    return dict(schema='heptakernel.shared-usercopy-v2-physical-observation.v1',status='PASS',scope=program['scope'],
        guest_planner_entries=counts[0],guest_terminal_entries=counts[1],guest_attach_entries=counts[2],
        guest_brk_entries=counts[3],physical_transactions=transactions,terminal_returns=returns,state_marks=state_marks,
        complete_root_bytes_compared=checked,records=len(records),maximum_observed_stack_extent=peak,
        full_owner_paging_pool_plan_stage_and_guards_compared=True,all_selected_errors_precede_data_writes=True,
        expectations_derived_from_native_observations=False,normalization='Only hardware A/D on originally present page-table entries',
        host_privileged_calls=0,default_syscall12_qualified=False,full_linux_acceptance='HOLD')
