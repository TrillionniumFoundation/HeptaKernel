#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exact three-stop device publication and CPL3 QMP/RSP replay."""
from __future__ import annotations
import ast,copy,json,struct,types
from pathlib import Path
import directory_workspace327_fd_cpl3_guest_v2_transport as matrix
core=matrix.original
SCHEMA='heptakernel.directory-workspace327-fd-cpl3-transport.v3'
PHASES=('startup','original-run','before-snapshot','device-run',
        'initial-snapshot','directory-run','final-snapshot','quit')
sha,json_value,stop_reply=matrix.sha,matrix.json_value,matrix.stop_reply
QMP,RSP=core.QMP,core.RSP
SNAPSHOT_ADDRESS,SNAPSHOT_CAPACITY=matrix.SNAPSHOT_ADDRESS,matrix.SNAPSHOT_CAPACITY
snapshot_mapping,boot_metadata,snapshot_bytes=matrix.snapshot_mapping,matrix.boot_metadata,matrix.snapshot_bytes

class Recorder(core.Recorder):
    def mark(self,name):
        assert name in PHASES
        self.put('phase',name.encode('ascii'))

def canonical_argv(launcher,image,machine,run):
    args=matrix.canonical_argv(launcher,image,machine,run)
    disk=Path(image).parent/'snapshot.ext2'
    assert ',' not in str(disk) and '\n' not in str(disk) and '\r' not in str(disk)
    def encoded(value):return json.dumps(value,sort_keys=True,separators=(',',':'))
    block=[
      '-blockdev',encoded(dict(driver='file',filename=str(disk),
        **{'node-name':'directory_file','read-only':True,'auto-read-only':False})),
      '-blockdev',encoded(dict(driver='raw',file='directory_file',
        **{'node-name':'directory_disk','read-only':True,'auto-read-only':False})),
      '-device','virtio-blk-pci-transitional,drive=directory_disk,num-queues=1,queue-size=1024,vectors=0,bus='+
        ('pci.0' if machine=='pc' else 'pcie.0')+',addr=4']
    assert args[-2:]==['-device','loader,file='+str(Path(image).with_name('snapshot32.elf'))]
    return args[:-2]+block+args[-2:]

def check_registers(text,phase,symbols,contract):
    if phase=='before':return core.check_registers(text,'initial',symbols,contract)
    if phase=='final':return core.check_registers(text,'final',symbols,contract)
    assert phase=='initial'
    value=core.registers(text)
    assert (value['CR0'],value['CR4'],value['CR3'])==(0x80010011,0x20,symbols['images']+28672)
    assert (value['CPL'],value['II'],value['A20'],value['SMM'],value['HLT'])==(0,0,1,0,0)
    assert value['RFL']&0x600==0 and value['RFL']&2
    assert value['CS']==24 and value['SS']==16 and value['EFER']==0xd00
    assert value['RIP']==symbols['device_guest_return'] and value['RAX']==0
    assert value['RSP']==symbols['directory_stack_top']
    return value

def validate(row,transcript,*,symbols,text_address,text_bytes,launcher,image,output,snapshot):
    assert isinstance(snapshot,bytes) and 0<len(snapshot)<=SNAPSHOT_CAPACITY and len(snapshot)%512==0
    assert symbols['directory_image']==SNAPSHOT_ADDRESS
    assert symbols['directory_image_end']==SNAPSHOT_ADDRESS+len(snapshot)
    run=Path(output)/row['machine']
    assert row['argv']==canonical_argv(launcher,image,row['machine'],run)
    contract=core.code_contract(symbols,text_address,text_bytes)
    records=core.read_records(transcript);replay=core.Replay(records)
    replay.mark('startup')
    greeting=core.decode_json(replay.take('qmp-rx'))
    assert set(greeting)=={'QMP'};greeting=greeting['QMP']
    assert set(greeting)=={'version','capabilities'}
    assert greeting['version']['qemu']=={'major':10,'minor':0,'micro':13}
    assert set(greeting['version'])=={'qemu','package'} and type(greeting['version']['package']) is str
    assert type(greeting['capabilities']) is list
    assert len(greeting['capabilities'])==len(set(greeting['capabilities']))
    assert set(greeting['capabilities'])<={'oob'}
    assert replay.qmp('qmp_capabilities')=={}
    replay.status('prelaunch')
    boundary,middle,final=(symbols[n] for n in ('guest_return','device_guest_return','directory_cpl3_stopped'))
    replay.mark('original-run')
    replay.rsp(f'Z1,{boundary:x},1','OK')
    first=replay.rsp('c','stop');assert row['phase_stop_reply']==first
    memory={phase:Path(row[phase]['memory']['path']).read_bytes() for phase in ('before','initial','final')}
    addresses=core.frame_addresses(memory['before'],symbols)
    assert all(core.frame_addresses(value,symbols)==addresses for value in memory.values())
    states={}
    def capture(phase):
        observed=row[phase]
        target=run/(phase+'-physical.bin')
        assert observed['memory']['path']==str(target) and observed['memory']['bytes']==core.MEMORY_BYTES
        assert len(memory[phase])==core.MEMORY_BYTES
        assert set(observed['frames'])==set(addresses)
        replay.status('debug')
        text=replay.qmp('human-monitor-command',{'command-line':'info registers'})
        assert type(text) is str and text==observed['registers']
        states[phase]=check_registers(text,phase,symbols,contract)
        assert replay.qmp('human-monitor-command',{'command-line':f'pmemsave 0 0x768000 "{target}"'})==''
        for name,address in addresses.items():
            saved=observed['frames'][name];target=run/(phase+'-frame-'+name+'.bin')
            assert saved['path']==str(target) and saved['bytes']==4096 and target.stat().st_size==4096
            assert replay.qmp('human-monitor-command',{'command-line':f'pmemsave {address:#x} 0x1000 "{target}"'})==''
        saved=observed['snapshot'];target=run/(phase+'-snapshot.bin')
        expected=bytes(len(snapshot)) if phase=='before' else snapshot
        assert saved['path']==str(target) and saved['bytes']==len(expected)
        snapshot_bytes(target.read_bytes(),expected)
        assert saved['sha256']==sha(expected)
        snapshot_mapping(memory[phase],symbols,len(snapshot))
        boot_metadata(memory[phase],symbols,image)
        assert replay.qmp('human-monitor-command',{'command-line':f'pmemsave {SNAPSHOT_ADDRESS:#x} {len(snapshot):#x} "{target}"'})==''
        assert set(observed['snapshot_guards'])=={'prefix','suffix'}
        for name,address in (('prefix',SNAPSHOT_ADDRESS-64),('suffix',SNAPSHOT_ADDRESS+len(snapshot))):
            saved=observed['snapshot_guards'][name];target=run/(phase+'-snapshot-'+name+'.bin')
            assert saved['path']==str(target) and saved['bytes']==64
            raw=target.read_bytes();assert len(raw)==64 and saved['sha256']==sha(raw)
            baseline=Path(row['before']['snapshot_guards'][name]['path']).read_bytes()
            assert raw==baseline,'unowned snapshot adjacency must never be written'
            assert replay.qmp('human-monitor-command',{'command-line':f'pmemsave {address:#x} 0x40 "{target}"'})==''
    replay.mark('before-snapshot');capture('before')
    replay.mark('device-run')
    replay.rsp(f'z1,{boundary:x},1','OK');replay.rsp(f'Z1,{middle:x},1','OK')
    device_stop=replay.rsp('c','stop');assert row['device_stop_reply']==device_stop
    replay.mark('initial-snapshot');capture('initial')
    replay.mark('directory-run')
    replay.rsp(f'z1,{middle:x},1','OK');replay.rsp(f'Z1,{final:x},1','OK')
    last=replay.rsp('c','stop');assert row['final_stop_reply']==last
    replay.rsp(f'z1,{final:x},1','OK')
    replay.mark('final-snapshot');capture('final')
    replay.mark('quit');assert replay.qmp('quit')=={}
    while replay.index<len(records) and records[replay.index]['kind']=='qmp-rx':
        replay.event(core.decode_json(replay.take('qmp-rx')))
    assert replay.take('qmp-eof')==replay.take('rsp-eof')==b''
    assert replay.index==len(records)
    assert replay.events==['RESUME','STOP','RESUME','STOP','RESUME','STOP','SHUTDOWN']
    assert row['gdb_commands']==replay.commands and len(replay.commands)==9
    assert replay.identifier==57
    return dict(schema=SCHEMA,status='PASS',records=len(records),qmp_commands=replay.identifier,
       qmp_event_order=replay.events,gdb_commands=replay.commands,first_stop=first,
       device_stop=device_stop,final_stop=last,registers=states,linked_callback_contract=contract,
       complete_snapshot_bytes=len(snapshot),zero_snapshot_before_device=True,
       complete_raw_qmp=True,complete_raw_rsp=True,guest_memory_writes=0,guest_register_writes=0,
       stopped_before_consumer=True,stop_boundary='before source cli/hlt')

def validator():
    namespace=dict(vars(core));namespace.update(validate=validate,canonical_argv=canonical_argv)
    return validate,namespace,derived_validate_source()[1]

def derived_validate_source():
    raw=Path(__file__).read_bytes()
    tree=ast.parse(raw);node=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='validate')
    source=ast.get_source_segment(raw.decode(),node)
    return source,dict(original_transport=matrix.derived_validate_source()[1],
       complete_qmp_commands=57,complete_gdb_commands=9,actual_device_publication_stop=True,
       original_qmp_rsp_clients_unchanged=True,source_sha256=sha(raw),validate_sha256=sha(source.encode()),
       read_only_device_backend=True,first_snapshot_contains_only_zeroes=True,
       original_twenty_cases_retained=True)

def mutation_controls(row,transcript,**context):
    raw=Path(matrix.__file__).read_text();tree=ast.parse(raw)
    node=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='mutation_controls')
    source=ast.get_source_segment(raw,node)
    assert source.count('assert len(found)==2')==1
    source=source.replace('assert len(found)==2','assert len(found)==3',1)
    namespace=dict(vars(matrix));namespace.update(validator=validator)
    exec(compile(source,str(Path(__file__))+'#retained-controls','exec'),namespace)
    results=namespace['mutation_controls'](row,transcript,**context)
    assert len(results)==33
    records=core.read_records(transcript)
    def reject(name,change):
        changed=copy.deepcopy(row);values=copy.deepcopy(records);change(changed,values)
        try:validate(changed,core.encoded(values),**context)
        except (AssertionError,ValueError,KeyError):
            results.append(dict(name=name,status='DETECTED',semantic_replay=True,
              outer_hash_gate_used=False,new_guest_executions=0))
        else:raise AssertionError(name)
    def argv(name,change):reject(name,lambda row,records:change(row['argv']))
    def block_change(args,ordinal,key,value):
        indexes=[i+1 for i,x in enumerate(args) if x=='-blockdev']
        data=json.loads(args[indexes[ordinal]]);data[key]=value
        args[indexes[ordinal]]=json.dumps(data,sort_keys=True,separators=(',',':'))
    argv('device-backing-not-readonly',lambda a:block_change(a,0,'read-only',False))
    argv('device-raw-not-readonly',lambda a:block_change(a,1,'read-only',False))
    argv('device-auto-readonly-fallback',lambda a:block_change(a,0,'auto-read-only',True))
    argv('device-backing-path-substituted',lambda a:block_change(a,0,'filename','/tmp/other.raw'))
    argv('device-raw-node-substituted',lambda a:block_change(a,1,'file','other'))
    def device_arg(args,tail):
        at=next(i for i,s in enumerate(args) if s.startswith('virtio-blk-pci-transitional,'))
        args[at]+=tail
    argv('device-wrong-queue',lambda a:device_arg(a,',queue-size=512'))
    argv('device-wrong-target',lambda a:device_arg(a,',addr=5'))
    def omit_device_phase(row,records):
        at=next(i for i,v in enumerate(records) if v['kind']=='phase' and bytes.fromhex(v['raw_hex'])==b'device-run')
        del records[at]
        for index,value in enumerate(records):value['seq']=index
    reject('device-stage-phase-omitted',omit_device_phase)
    def wrong_middle_stop(row,records):row['device_stop_reply']='T03thread:01;'
    reject('device-stage-wrong-stop-signal',wrong_middle_stop)
    def wrong_middle_rip(row,records):
        old=row['initial']['registers'];new=old.replace('RIP='+format(context['symbols']['device_guest_return'],'016x'),
          'RIP='+format(context['symbols']['guest_return'],'016x'),1)
        assert old!=new;row['initial']['registers']=new
        found=0
        for value in records:
            if value['kind']!='qmp-rx':continue
            answer=core.decode_json(bytes.fromhex(value['raw_hex']))
            if answer.get('return')==old:
                answer['return']=new;value['raw_hex']=(json.dumps(answer,sort_keys=True)+'\n').encode().hex();found+=1
        assert found==1
    reject('device-stage-registers-from-old-stop',wrong_middle_rip)
    def guard_address(row,records):
        found=0
        for value in records:
            if value['kind']!='qmp-tx':continue
            request=core.decode_json(bytes.fromhex(value['raw_hex']))
            line=request.get('arguments',{}).get('command-line','')
            if line.startswith('pmemsave 0x3ffffc0 '):
                request['arguments']['command-line']=line.replace('0x3ffffc0','0x3ffff80',1)
                value['raw_hex']=(json.dumps(request,sort_keys=True)+'\n').encode().hex();found+=1;break
        assert found==1
    reject('snapshot-adjacent-guard-address',guard_address)
    try:snapshot_bytes(context['snapshot'],bytes(len(context['snapshot'])))
    except AssertionError:
        results.append(dict(name='preloaded-filesystem-instead-of-zero-destination',status='DETECTED',
          semantic_replay=True,exact_shared_byte_validator=True,outer_hash_gate_used=False,new_guest_executions=0))
    else:raise AssertionError('filesystem fixture unexpectedly contains only zero bytes')
    assert len(results)==45
    return results
