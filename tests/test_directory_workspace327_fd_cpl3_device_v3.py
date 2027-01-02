#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure source, full-byte and raw-transport checks; never compile or boot a subject."""
from __future__ import annotations
import argparse,ast,copy,ctypes,hashlib,io,itertools,json,struct,sys,tempfile,types,unittest
from pathlib import Path
if not __debug__ or sys.flags.optimize:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
FORBIDDEN=[]
def audit(event,args):
    if event in ('subprocess.Popen','os.system','os.exec','os.posix_spawn',
                 'ctypes.dlopen','socket.connect','socket.bind'):
        FORBIDDEN.append(event);raise AssertionError('source-only check attempted execution: '+event)
sys.addaudithook(audit)
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import directory_workspace327_fd_cpl3_guest_v3_support as support
import directory_workspace327_fd_cpl3_guest_v3_observer as observer
import directory_workspace327_fd_cpl3_guest_v3_transport as transport
import directory_workspace327_fd_cpl3_guest_v3_stack as stacks
import test_directory_workspace327_fd_cpl3_guest_v3 as driver
import test_directory_workspace327_fd_cpl3_matrix_v2 as matrix_tests
import test_directory_workspace327_fd_cpl3_transport_v1 as prior_tests
import test_directory_workspace327_device_snapshot_v3_source as producer_tests
cases=support.cases
sha=support.sha
def refused(function):
    try:function()
    except (AssertionError,ValueError,KeyError,IndexError,struct.error):return
    raise AssertionError('negative input accepted')

def device_fixture(disk):
    before=bytearray(0x768000)
    symbols=dict(images=0x200000,boot=0x18000,resident_end=0x5d6000,
      directory_stack_bottom=0x300000,directory_stack_top=0x340000,
      directory_image=0x4000000,directory_image_end=0x4000000+len(disk))
    at=0x500000
    for name,size in observer.OWNED.items():
        at=(at+63)&~63;symbols[name]=at;at+=size
    assert at<symbols['resident_end']
    struct.pack_into('<6Q',before,symbols['boot']+96,0x100000,symbols['resident_end'],
       0x5df000,0x5ea000,0x5ef000,0x5f1000)
    struct.pack_into('<3Q',before,symbols['boot']+6872,0,0,1)
    struct.pack_into('<QQII',before,symbols['boot']+6896,0x100000,0x7f00000,1,1)
    initial=bytearray(before);size=len(disk);count=size//512;pages=(size+4095)//4096
    root=symbols['images']+28672
    meta=(0x3330445053334448,3,1,0x4000000,size,count,1000000,pages,1,0,9,1,
          root,root,0x46,0x46,symbols['resident_end'],1,48)+(0,)*13
    struct.pack_into('<32Q',initial,symbols['device_meta'],*meta)
    request=bytearray(3104);request[:48]=before[symbols['boot']+6872:symbols['boot']+6920]
    struct.pack_into('<2Q',request,0,0x4000000,pages)
    initial[symbols['device_request']:symbols['device_request']+3104]=request
    struct.pack_into('<2Q',initial,symbols['device_reply'],0,pages)
    canaries=(0x1122334455667788,0x2233445566778899,0x33445566778899aa,
              0x445566778899aabb,0x5566778899aabbcc,0x66778899aabbccdd)
    def record(arguments,result):
        rsp=symbols['directory_stack_top']-128
        return struct.pack('<32Q',*arguments,result,1,1,rsp,rsp,0x46,0x46,root,root,
           *canaries,*canaries,*((0,)*5))
    args=(symbols['device_request'],48,symbols['device_reply'],16,symbols['device_unused'],16)
    at=symbols['device_admission_call'];initial[at:at+256]=record(args,0)
    for i,args in enumerate(observer.expected_arguments(size)):
        at=symbols['device_calls']+i*256
        initial[at:at+256]=record(args,0 if i==8 else (1<<64)-22)
    context=dict(magic=int.from_bytes(b'VBLK0003','little'),phase=1,pci_target=0x80002000,
       io_base=0xc000,command_before=0,command_after=5,host_features=32,guest_features=32,
       queue_size=1024,queue_pfn=0x5e0,capacity_sectors=count,avail_idx=count,last_used_idx=count,
       request_sector=count-1,request_op=1,submissions=count,completions=count,polls=count,
       last_used_head=0,last_used_len=513,last_status_byte=0,last_result=1,device_status=7,
       saved_cf8=0,last_isr=1,pci_identity=0x10011af4,class_revision=0x01000000,
       subsystem_word=0x21af4,bar0_raw=0xc001,header_word=0,capability_count=0,failure_code=0)
    struct.pack_into('<32Q',initial,0x5f0000,*(context[k] for k in observer.CONTEXT_FIELDS))
    dma=bytearray(36864)
    for slot,address,length,flags,next_ in (
       (0,0x5e8000,16,1,1),(1,0x5e8200,512,3,2),(2,0x5e8400,1,2,0)):
        struct.pack_into('<QIHH',dma,slot*16,address,length,flags,next_)
    struct.pack_into('<HH',dma,0x4000,1,count);struct.pack_into('<HH',dma,0x5000,0,count)
    for slot in range(min(count,1024)):struct.pack_into('<II',dma,0x5004+slot*8,0,513)
    struct.pack_into('<IIQ',dma,0x8000,0,0,count-1);dma[0x8200:0x8400]=disk[-512:]
    struct.pack_into('<I',dma,0x8400,0xffffff00)
    initial[0x5e0000:0x5e9000]=dma
    frames={f'{t}-{r}':bytes(4096) for t in (0,1) for r in range(6)}
    guards={phase:dict(prefix=b'P'*64,suffix=b'S'*64) for phase in ('before','initial','final')}
    return dict(before_memory=bytes(before),initial_memory=bytes(initial),final_memory=bytes(initial),
       symbols=symbols,disk=disk,before_snapshot=bytes(size),initial_snapshot=disk,final_snapshot=disk,
       before_frames=frames,initial_frames=dict(frames),guard_snapshots=guards)

def protocol_fixture(directory,snapshot):
    directory.mkdir()
    row,_,context=matrix_tests.transport_fixture(directory,snapshot)
    run=directory/'pc';symbols=context['symbols'];symbols['device_guest_return']=0x100500
    old=copy.deepcopy(row['initial']);before={}
    target=run/'before-physical.bin';target.write_bytes(Path(old['memory']['path']).read_bytes())
    before['memory']=dict(path=str(target),bytes=target.stat().st_size)
    before['frames']={}
    for name,value in old['frames'].items():
        target=run/('before-frame-'+name+'.bin');target.write_bytes(Path(value['path']).read_bytes())
        before['frames'][name]=dict(path=str(target),bytes=4096)
    before['registers']=old['registers']
    target=run/'before-snapshot.bin';target.write_bytes(bytes(len(snapshot)))
    before['snapshot']=dict(path=str(target),bytes=len(snapshot),sha256=sha(target.read_bytes()))
    row['before']=before
    row['initial']['registers']=old['registers'].replace(
       'RIP='+format(symbols['guest_return'],'016x'),'RIP='+format(symbols['device_guest_return'],'016x'),1).replace(
       'RSP='+format(0x280000,'016x'),'RSP='+format(symbols['directory_stack_top'],'016x'),1)
    for phase in ('before','initial','final'):
        row[phase]['snapshot_guards']={}
        for name in ('prefix','suffix'):
            target=run/(phase+'-snapshot-'+name+'.bin');target.write_bytes(b'g'*64)
            row[phase]['snapshot_guards'][name]=dict(path=str(target),bytes=64,sha256=sha(target.read_bytes()))
    row['argv']=transport.canonical_argv(context['launcher'],context['image'],'pc',run)
    row['device_stop_reply']='T05thread:01;'
    row['gdb_commands']=['Z1,100100,1','c','z1,100100,1','Z1,100500,1','c',
                         'z1,100500,1','Z1,100400,1','c','z1,100400,1']
    records=[];identifier=0
    def add(kind,raw):records.append(dict(seq=len(records),kind=kind,raw_hex=raw.hex()))
    def mark(name):add('phase',name.encode())
    def wire(value):return (json.dumps(value,sort_keys=True)+'\n').encode()
    def event(name):
        value=dict(event=name,timestamp=dict(seconds=1,microseconds=2))
        if name=='SHUTDOWN':value['data']=dict(guest=False,reason='host-qmp-quit')
        return value
    def qmp(command,arguments,answer,events=()):
        nonlocal identifier
        identifier+=1;request=dict(execute=command,id=identifier)
        if arguments is not None:request['arguments']=arguments
        add('qmp-tx',wire(request))
        for name in events:add('qmp-rx',wire(event(name)))
        response=wire(dict(id=identifier,**{'return':answer}))
        if identifier in (1,2):
            response=prior_tests.ACTUAL_QEMU10_CAPABILITIES if identifier==1 else prior_tests.ACTUAL_QEMU10_STATUS
            assert transport.core.decode_json(response)==dict(id=identifier,**{'return':answer})
        add('qmp-rx',response)
    def rsp(command,answer):
        add('rsp-tx-packet',transport.core.packet(command));add('rsp-rx-ack',b'+')
        add('rsp-rx-packet',transport.core.packet(answer));add('rsp-tx-ack',b'+')
    addresses=transport.core.frame_addresses(Path(row['before']['memory']['path']).read_bytes(),symbols)
    def capture(phase):
        qmp('query-status',None,dict(running=False,status='debug'),('RESUME','STOP'))
        qmp('human-monitor-command',{'command-line':'info registers'},row[phase]['registers'])
        qmp('human-monitor-command',{'command-line':f'pmemsave 0 0x768000 "{run/(phase+"-physical.bin")}"'},'')
        for name,address in addresses.items():
            qmp('human-monitor-command',{'command-line':f'pmemsave {address:#x} 0x1000 "{run/(phase+"-frame-"+name+".bin")}"'},'')
        qmp('human-monitor-command',{'command-line':f'pmemsave 0x4000000 {len(snapshot):#x} "{run/(phase+"-snapshot.bin")}"'},'')
        for name,address in (('prefix',0x4000000-64),('suffix',0x4000000+len(snapshot))):
            qmp('human-monitor-command',{'command-line':f'pmemsave {address:#x} 0x40 "{run/(phase+"-snapshot-"+name+".bin")}"'},'')
    mark('startup');add('qmp-rx',prior_tests.ACTUAL_QEMU10_GREETING)
    qmp('qmp_capabilities',None,{});qmp('query-status',None,dict(running=False,status='prelaunch'))
    mark('original-run');rsp('Z1,100100,1','OK');rsp('c','T05thread:01;')
    mark('before-snapshot');capture('before')
    mark('device-run');rsp('z1,100100,1','OK');rsp('Z1,100500,1','OK');rsp('c','T05thread:01;')
    mark('initial-snapshot');capture('initial')
    mark('directory-run');rsp('z1,100500,1','OK');rsp('Z1,100400,1','OK');rsp('c','T05thread:01;');rsp('z1,100400,1','OK')
    mark('final-snapshot');capture('final')
    mark('quit');qmp('quit',None,{},('SHUTDOWN',));add('qmp-eof',b'');add('rsp-eof',b'')
    assert identifier==57
    return row,transport.core.encoded(records),context

def projection_fixture(snapshot):
    def nobits(image):
        parsed,raw=matrix_tests.elf_fixture(image)
        parsed=copy.deepcopy(parsed);raw=raw[:0x3000]
        parsed['sections']['.directory_snapshot'].update(type=8,flags=3,data=b'')
        parsed['segments'][-1].update(flags=6,file_bytes=0,offset=0)
        return parsed,raw
    old=matrix_tests.projection_fixture
    function=types.FunctionType(old.__code__,dict(old.__globals__,elf_fixture=nobits),
       old.__name__,old.__defaults__,old.__closure__)
    return function(snapshot)

def checks(output):
    names=[]
    stream=io.StringIO()
    tested=unittest.TextTestRunner(stream=stream,verbosity=2).run(
       unittest.defaultTestLoader.loadTestsFromModule(producer_tests))
    (output/'producer-tests.txt').write_text(stream.getvalue())
    assert tested.wasSuccessful() and tested.testsRun==22
    names.extend('producer-'+str(i) for i in range(22))
    support.source_contract();stacks.derived_source();transport.derived_validate_source()
    names.extend(('exact-original-source-composition','original-stack-policies-add-device-phase','exact-three-stop-contract'))
    catalog=cases.catalog();assert len(catalog)==10
    for case in catalog:
        fixture=device_fixture(case['image'])
        result=observer.observe_device(**fixture)
        assert result['native_snapshot_returns']==9 and result['shape_refusals']==8
        assert result['device']['device_completed_reads']==len(case['image'])//512
        names.append('complete-device-bytes-'+case['name'])
    fixture=device_fixture(catalog[0]['image'])
    controls=observer.device_corruption_controls(fixture)
    assert len(controls)==25
    names.extend(row['name'] for row in controls)
    original=bytearray(fixture['initial_memory']);at=fixture['symbols']['device_admission_call']+48
    struct.pack_into('<Q',original,at,1<<32)
    struct.pack_into('<Q',original,fixture['symbols']['device_meta']+72,1<<32)
    changed=dict(fixture,initial_memory=bytes(original),final_memory=bytes(original))
    assert observer.observe_device(**changed)['admission_call']['raw_result_u64']==1<<32
    names.append('u32-e820-status-and-full-u64-producer-contracts-distinct')
    def request(records,pages=2):
        return struct.pack('<3Q',0x4000000,pages,len(records))+b''.join(struct.pack('<QQII',*r) for r in records)
    good=(0x100000,0x7f00000,1,1)
    admitted=observer.resource_admissions(request([good]),0x5d6000)
    assert set(admitted)=={'resident','original_dma_with_guards','original_context_with_guards'}
    names.append('original-resident-dma-context-actual-map-admission')
    for label,start in (('resident',0x100000),('dma',0x5e0000),('context',0x5f0000)):
        raw=request([good,(start,4096,2,1)])
        observer.e820_admit(raw)
        refused(lambda raw=raw:observer.resource_admissions(raw,0x5d6000))
        names.append('actual-map-refuses-'+label+'-reserved-overlap')
    observer.e820_admit(request([good]))
    observer.e820_admit(request([(0x4001000,4096,1,1),(0x4000000,4096,1,1)]))
    observer.e820_admit(request([good,(0x4000000,4096,2,0)]))
    names.extend(('full-original-e820-coverage','unordered-joined-e820-coverage','disabled-exclusion-does-not-conflict'))
    for label,records in (
      ('hole',[(0x4000000,4096,1,1)]),
      ('disabled-ram',[(0x4000000,8192,1,0)]),
      ('reserved-overlap',[good,(0x4000000,4096,2,1)]),
      ('nonvolatile-overlap',[good,(0x4000000,4096,1,3)]),
      ('malformed-zero',[good,(1,0,1,1)]),
      ('malformed-overflow',[good,((1<<64)-1,2,1,1)])):
        refused(lambda rows=records:observer.e820_admit(request(rows)))
        names.append('e820-'+label)
    with tempfile.TemporaryDirectory(prefix='d3-') as temporary:
        temporary=Path(temporary)
        row,raw,context=protocol_fixture(temporary/'p',catalog[0]['image'])
        observed=transport.validate(row,raw,**context)
        assert observed['qmp_commands']==57 and len(observed['gdb_commands'])==9
        names.append('complete-three-stop-actual-qemu10-wire-schema')
        results=transport.mutation_controls(row,raw,**context)
        assert len(results)==45
        names.extend(row['name'] for row in results)
        inputs={}
        for key,value in cases.guest_inputs(catalog[0]).items():
            path=temporary/(key+'.bin');path.write_bytes(value);inputs[key]=path
        for task in (0,1):
            path=temporary/f'user{task}.bin';path.write_bytes(b'\x90')
            inputs['directory_user'+str(task)]=path
        source=support.boot_source(inputs)
        assert '.directory_snapshot,"aw",@nobits' in source
        assert '.skip 8388608' in source and '.incbin '+json.dumps(str(inputs['directory_image'])) not in source
        assert source.count('call directory327_device_snapshot_v3')==1
        assert source.count('call native_directory_workspace327_device_snapshot_v3')==1
        assert source.count('call boot_native_e820')==1
        assert support.boot_source(dict(reversed(tuple(inputs.items()))))==source
        saved=json.loads(json.dumps({k:str(v) for k,v in inputs.items()},sort_keys=True))
        assert support.boot_source({k:Path(v) for k,v in saved.items()})==source
        names.extend(('snapshot-not-embedded-nobits','native-call-sites-once','boot-key-order-and-json-roundtrip'))
        refused(lambda:support.boot_source(dict(inputs,extra=temporary/'extra')))
        names.append('boot-extra-input-refused')
    for case in catalog:
        raw=projection_fixture(case['image'])
        low,high=support.load_projection_bytes(raw,case)
        proof=support.verify_projection_bytes(raw,low,high,case)
        assert proof['partitions'][-1]['file_bytes']==0
        assert proof['partitions'][-1]['zero_fill_bytes']==len(case['image'])
        refused(lambda:support.verify_projection_bytes(raw,low,high+case['image'],case))
        results=support.projection_controls(raw,low,high,case)
        assert len(results)==14
        names.append('complete-nobits-load-partition-'+case['name'])
    names.extend('nobits-projection-'+row['name'] for row in results)
    assert driver.invocation_counts('FRESH_BUILD')['subject_hia_compiler_processes']==22
    assert driver.invocation_counts('SAVED_READBACK')['core_gate_compiler_processes']==1
    assert driver.invocation_counts('SAVED_READBACK')['native_gate_calls']==2
    assert driver.invocation_counts('SAVED_READBACK')['guest_executions']==0
    names.append('fresh-saved-counts-retain-both-real-gates')
    paths=support.paths();assert all(p.is_file() for p in paths)
    for p in paths:
        if p.suffix=='.py':ast.parse(p.read_bytes(),filename=str(p))
    assert not FORBIDDEN
    return dict(schema='heptakernel.directory-workspace327-fd-cpl3-device-python.v3',
      status='PASS',checks=names,checks_count=len(names),producer_unit_tests=22,
      complete_matrix_cases=10,synthetic_device_controls=25,synthetic_transport_controls=45,
      projection_controls_per_case=14,source_inputs={str(p.relative_to(ROOT)):support.identity(p) for p in paths},
      compiler_invocations=0,native_subject_calls=0,guest_executions=0,
      forbidden_operation_events=FORBIDDEN,guest_qualification='NOT_RUN',
      synthetic_observer_and_protocol_only=True,full_linux_acceptance='HOLD')

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--output',required=True)
    args=parser.parse_args();out=Path(args.output).resolve();out.mkdir(parents=True,exist_ok=False)
    result=checks(out)
    (out/'report.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
    print(json.dumps({k:v for k,v in result.items() if k!='source_inputs'},sort_keys=True))
if __name__=='__main__':main()
