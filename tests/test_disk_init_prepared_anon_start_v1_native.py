#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Native cold-caller sequencing with real ordinary providers and a host fixture.

The existing C import observer is only a transport/ordering fixture. No actual
prepared VM initializer, publisher or zero owner is linked into these libraries.
"""
from __future__ import annotations
import argparse
import ast
import ctypes as C
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('prepared cold caller native checks require assertions')
sys.dont_write_bytecode=True
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import disk_init_prepared_anon_start_v1_build_support as native
import test_disk_init_brk_boot_prepare_v1 as ordinary
import test_disk_init_anon_start as original
from hia_object_snapshot import sealed_objects,verify_originals
from hia_link_scalar_support import elf

identity,sha,write_json=native.identity,native.sha,native.write_json
SCHEMA='heptakernel.prepared-anon-start-native-sequencing.v1'
FIXTURE=ROOT/'tests/fixtures/disk_init_anon_start_double.c'
MAX=(1<<64)-1
EDITS={
    'ignore-ordinary-refusal':('prepared:bool = compare.eq(prepare_status,zero)',
        'prepared:bool = compare.eq(zero,zero)'),
    'misbound-pool':('pool_at:usize = const() {"value":40960}',
        'pool_at:usize = const() {"value":40961}'),
    'truncate-private-result':('  ret(finished_status)',
        '  low:u32 = int.cast(finished_status) {"mode":"wrap"}\n  wide:u64 = int.cast(low) {"mode":"wrap"}\n  ret(wide)'),
}

def source_paths():
    paths=set(native.source_paths())|{Path(__file__).resolve(),FIXTURE,
        Path(original.__file__).resolve(),Path(ordinary.__file__).resolve()}
    pending=[path for path in paths if path.suffix=='.py'];seen=set()
    while pending:
        path=pending.pop().resolve()
        if path in seen:continue
        assert path.is_relative_to(ROOT) and path.is_file() and not path.is_symlink();seen.add(path)
        for node in ast.walk(ast.parse(path.read_bytes())):
            names=[]
            if isinstance(node,ast.Import):names=[alias.name for alias in node.names]
            elif isinstance(node,ast.ImportFrom) and node.module:
                names=[node.module,*(node.module+'.'+alias.name for alias in node.names)]
            for name in names:
                suffix=Path(*name.split('.')).with_suffix('.py')
                for candidate in (ROOT/suffix,ROOT/'tools'/suffix,ROOT/'tests'/suffix):
                    if candidate.is_file():pending.append(candidate)
    return sorted(paths|seen)

def plans():
    image,system=ordinary.fixture();observation=struct.pack('<2Q',7,0x1122334455667788)
    roots=(image,system,observation);rows=[]
    def add(name,before=roots,lengths=None,status=0,library='correct',wrong=False):
        rows.append(dict(id=name,before=before,lengths=tuple(map(len,before)) if lengths is None else tuple(lengths),
            terminal_status=status,payload=0xfedcba9876543210,library=library,wrong_control=wrong))
    for status in original.STATUSES:
        for count in (0,MAX):
            add(f'status-{status}-count-{count}',(image,system,struct.pack('<2Q',count,0x1122334455667788)),status=status)
    bad_image=bytes([0])+image[1:]
    add('bad-ELF',(bad_image,system,observation))
    for at in range(0,256,8):
        state=bytearray(system);state[at]^=1
        add(f'configuration-word-{at//8}',(image,bytes(state),observation))
    for at in (256,752,1168,1200,1280,1408,8192,32768,40959):
        state=bytearray(system);state[at]=0x81
        add(f'cold-byte-{at}',(image,bytes(state),observation))
    for role,values in ((0,(0,175,65537,MAX)),(1,(0,65599,65601,MAX)),(2,(0,15,17,MAX))):
        for value in values:
            lengths=list(map(len,roots));lengths[role]=value
            add(f'shape-{role}-{value}',lengths=lengths)
    status,prepared=ordinary.expected(roots[:2],tuple(map(len,roots[:2])));assert status==0
    add('already-prepared',(*prepared,observation))
    add('full-width-ordinary-provider',(bad_image,system,observation),library='full-width-provider-probe')
    add('control-ignore-ordinary-refusal',(bad_image,system,observation),library='ignore-ordinary-refusal',wrong=True)
    add('control-misbound-pool',library='misbound-pool',wrong=True)
    add('control-truncate-private-result',status=1<<32,library='truncate-private-result',wrong=True)
    assert len({row['id'] for row in rows})==len(rows)
    return rows

def prediction(case,addresses):
    image,system,observation=case['before'];lengths=case['lengths']
    if not (176<=lengths[0]<=65536 and lengths[1:]==(65600,16)):
        return ordinary.EINVAL,case['before'],[0]*20
    status,prepared=ordinary.expected((image,system),lengths[:2])
    if case['library']=='full-width-provider-probe':
        assert status==ordinary.policy.ENOEXEC and prepared==(image,system);status=1<<32
    if status:
        after_observation=struct.pack('<2Q',(int.from_bytes(observation[:8],'little')+1)&MAX,status)
        return status,(image,system,after_observation),[0]*20
    result,after,observed=original.prediction((prepared[1],observation),(65600,16),
        (case['terminal_status'],case['payload']),addresses[1:])
    return result,(prepared[0],*after),observed

def source_for(name):
    source=(ROOT/native.author.SOURCE).read_bytes()
    if name in EDITS:
        old,new=(value.encode() for value in EDITS[name]);assert source.count(old)==1
        source=source.replace(old,new)
    return source

def link_binding(caller,providers,library):
    paths=[caller,*providers]
    result=native.vm.vm_contract.elf(Path(library).read_bytes())
    cold=native.contract.linked_binding(Path(caller).read_bytes(),library,imports=native.IMPORTS,exports=native.EXPORTS)
    # These three subject objects contain only declared function-call rel32s.
    # The separately compiled C observer may also address its own private data.
    import disk_init_anon_coordinator_build_support as binding
    bound=binding.linked_object_bindings([Path(path).read_bytes() for path in paths],library)
    section=result['sections']['.text'];raw=Path(library).read_bytes()
    for row in bound:
        start=row['base']-section['address']
        assert native.ordinary.executable_bytes(raw,row['base'],row['text_bytes'])==section['data'][start:start+row['text_bytes']]
    assert result['sections']['.hia.abi']['data']==b''.join(elf(Path(path).read_bytes())['sections']['.hia.abi']['data'] for path in providers)
    return dict(caller=cold,subjects=bound,complete_subject_text_and_RX_bound=True,
        fixture_is_actual_privileged_provider=False)

def load(path):
    library=C.CDLL(str(path));function=getattr(library,native.author.EXPORT)
    function.argtypes=[C.c_void_p,C.c_uint64]*3;function.restype=C.c_uint64
    library.configure.argtypes=[C.c_void_p,C.c_void_p,C.c_uint64,C.c_uint64];library.configure.restype=None
    library.observations.argtypes=[];library.observations.restype=C.c_void_p
    parsed=elf(Path(path).read_bytes());text=parsed['sections']['.text']
    base=C.cast(function,C.c_void_p).value-parsed['symbols'][native.author.EXPORT]['value']
    def reread():assert C.string_at(base+text['address'],text['size'])==text['data']
    reread();return library,function,reread

def campaign(build_report,output):
    built=json.loads(Path(build_report).read_bytes());native.verify(built)
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False);path=output/'report.json'
    result=dict(schema=SCHEMA,status='FAIL',output=str(output),build_report=identity(build_report),
        calls=dict(attempted=0,known_return=0,complete_observation=0),observations=[],commands=[],
        actual_privileged_provider_calls=0,guest_executions=0,default_runtime_adopted=False,
        initializer_is_explicit_host_fixture=True,full_linux_acceptance='HOLD')
    write_json(path,result)
    try:
        result['source_inputs']={str(item.relative_to(ROOT)):identity(item) for item in source_paths()}
        for name,row in result['source_inputs'].items():
            target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
            data=(ROOT/name).read_bytes();assert sha(data)==row['sha256'];target.write_bytes(data);target.chmod(row['mode'])
        tools={name:Path(shutil.which(name) or '').resolve() for name in ('cc','ld','nm')}
        assert all(item.is_file() for item in tools.values());result['tools']={name:identity(item) for name,item in tools.items()}
        def command(argv,*,input=None,env=None,pass_fds=()):
            index=len(result['commands']);record=dict(index=index,argv=list(map(str,argv)),attempted=True,known_return=False,
                empty_PATH=env=={'PATH':''},input_sha256=None if input is None else sha(input))
            result['commands'].append(record);write_json(path,result)
            run=subprocess.run(record['argv'],input=input,env=env,capture_output=True,timeout=60,pass_fds=pass_fds)
            stdout=output/f'command-{index}.stdout';stderr=output/f'command-{index}.stderr'
            stdout.write_bytes(run.stdout);stderr.write_bytes(run.stderr)
            record.update(known_return=True,exit_code=run.returncode,stdout=identity(stdout),stderr=identity(stderr))
            write_json(path,result);assert run.returncode==0 and not run.stderr,record
            return run.stdout
        fixture=output/'initializer-observer.o'
        command([tools['cc'],'-O2','-fPIC','-ffreestanding','-fno-builtin','-fno-stack-protector',
            '-Wall','-Wextra','-Werror','-Dnative_disk_init_anon_init='+native.author.TERMINAL,
            '-c',FIXTURE,'-o',fixture])
        result['fixture']=dict(source=identity(FIXTURE),object=identity(fixture),
            exact_preprocessor_rename='native_disk_init_anon_init='+native.author.TERMINAL,
            original_privileged_provider_absent=True)
        callers={'correct':built['object']['path']};result['controls']={}
        compiler=built['compiler']['path']
        for name in EDITS:
            source=source_for(name);target=output/(name+'.o');(output/(name+'.hepta')).write_bytes(source)
            streams=[command([compiler],input=source,env={'PATH':''}) for _ in range(2)]
            assert streams[0]==streams[1] and streams[0].startswith(b'\x7fELF');target.write_bytes(streams[0])
            observed=native.contract.inspect_object(streams[0],imports=native.IMPORTS,exports=native.EXPORTS)
            result['controls'][name]=dict(source=identity(output/(name+'.hepta')),object=identity(target),contract=observed)
            callers[name]=str(target)
        boot=json.loads(Path(built['boot_build_report']['path']).read_bytes())
        libraries={};result['libraries']={}
        for name in ('correct','full-width-provider-probe',*EDITS):
            variant='full-width-provider-probe' if name=='full-width-provider-probe' else 'correct'
            caller=callers.get(name,callers['correct'])
            providers=[boot['modules'][variant]['objects'][role]['path'] for role in ('adapter','provider')]
            paths=[caller,*providers,str(fixture)];hashes=[sha(Path(item).read_bytes()) for item in paths]
            shared=output/(name+'.so')
            with sealed_objects(paths,hashes) as snapshot:
                command([tools['ld'],'-shared','--no-undefined','-Bsymbolic','-z','noexecstack','--build-id=none',
                    '-o',shared,*snapshot['paths']],pass_fds=snapshot['descriptors'])
                verify_originals(paths,snapshot['payloads'])
            assert not command([tools['nm'],'-u',shared])
            result['libraries'][name]=dict(library=identity(shared),object_paths=paths,object_sha256=hashes,
                binding=link_binding(caller,providers,shared),seal_mask=15)
            libraries[name]=load(shared)
        journal=output/'journal.jsonl'
        def event(row):
            with journal.open('a') as stream:
                stream.write(json.dumps(row,sort_keys=True)+'\n');stream.flush();os.fsync(stream.fileno())
        for case in plans():
            owners=[original.Root(raw) for raw in case['before']];addresses=[owner.pointer for owner in owners]
            ranges=sorted((C.addressof(owner.owner),C.addressof(owner.owner)+len(owner.owner)) for owner in owners)
            assert all(left[1]<=right[0] for left,right in zip(ranges,ranges[1:]))
            library,function,reread=libraries[case['library']]
            library.configure(addresses[1],addresses[2],case['terminal_status'],case['payload'])
            before=[ordinary.store_root(output,raw) for raw in case['before']]
            event(dict(stage='attempt',id=case['id'],before=before,lengths=case['lengths'],library=case['library']))
            result['calls']['attempted']+=1;write_json(path,result)
            status=int(function(*(word for pair in zip(addresses,case['lengths']) for word in pair)))
            result['calls']['known_return']+=1;event(dict(stage='return',id=case['id'],status=status));write_json(path,result)
            after=tuple(owner.read() for owner in owners)
            observations=list(struct.unpack('<20Q',C.string_at(library.observations(),160)))
            expected=prediction(case,addresses)
            assert ((status,after,observations)!=expected) if case['wrong_control'] else ((status,after,observations)==expected),case['id']
            reread()
            record=dict(id=case['id'],library=case['library'],lengths=case['lengths'],status=status,
                terminal_status=case['terminal_status'],payload=case['payload'],wrong_control=case['wrong_control'],
                before=before,after=[ordinary.store_root(output,raw) for raw in after],addresses=addresses,
                allocation_ranges=ranges,fixture_observations=observations,full_loaded_text_reread=True)
            result['observations'].append(record);result['calls']['complete_observation']+=1
            event(dict(stage='observation',id=case['id'],observation=record));write_json(path,result)
        result.update(status='PASS',journal=identity(journal),
            correct_calls=sum(not case['wrong_control'] for case in plans()),
            wrong_controls_detected=[case['library'] for case in plans() if case['wrong_control']],
            actual_fixture_calls=sum(row['fixture_observations'][0] for row in result['observations']),
            new_hia_object_compiler_invocations=6)
        result['artifacts']={name:row for name,row in native.vm.tree_inventory(output).items() if name!='report.json'}
        for _,_,reread in libraries.values():reread()
        verify(result,verify_dependencies=False)
    except BaseException as error:
        result.update(status='FAIL',error=repr(error));raise
    finally:write_json(path,result)
    return result

def verify(result,*,verify_dependencies=True):
    assert result['schema']==SCHEMA and result['status']=='PASS'
    assert identity(result['build_report']['path'])==result['build_report']
    built=json.loads(Path(result['build_report']['path']).read_bytes())
    if verify_dependencies:native.verify(built)
    output=Path(result['output'])
    assert set(result['source_inputs'])=={str(path.relative_to(ROOT)) for path in source_paths()}
    for name,row in result['source_inputs'].items():
        assert identity(ROOT/name)==row and native.vm.relative_identity(identity(output/'inputs'/name))==native.vm.relative_identity(row)
    for row in result['tools'].values():assert identity(row['path'])==row
    assert identity(FIXTURE)==result['fixture']['source']
    assert identity(result['fixture']['object']['path'])==result['fixture']['object']
    assert result['fixture']['exact_preprocessor_rename']=='native_disk_init_anon_init='+native.author.TERMINAL
    assert result['fixture']['original_privileged_provider_absent']
    assert set(result['controls'])==set(EDITS)
    for name,row in result['controls'].items():
        assert identity(row['source']['path'])==row['source'] and Path(row['source']['path']).read_bytes()==source_for(name)
        assert identity(row['object']['path'])==row['object']
        assert native.contract.inspect_object(Path(row['object']['path']).read_bytes(),imports=native.IMPORTS,exports=native.EXPORTS)==row['contract']
    assert set(result['libraries'])=={'correct','full-width-provider-probe',*EDITS}
    boot=json.loads(Path(built['boot_build_report']['path']).read_bytes())
    for name,row in result['libraries'].items():
        variant='full-width-provider-probe' if name=='full-width-provider-probe' else 'correct'
        caller=result['controls'][name]['object']['path'] if name in EDITS else built['object']['path']
        providers=[boot['modules'][variant]['objects'][role]['path'] for role in ('adapter','provider')]
        assert row['object_paths']==[caller,*providers,result['fixture']['object']['path']]
        assert identity(row['library']['path'])==row['library'] and row['seal_mask']==15
        assert [sha(Path(path).read_bytes()) for path in row['object_paths']]==row['object_sha256']
        assert row['binding']==link_binding(row['object_paths'][0],row['object_paths'][1:3],row['library']['path'])
    for index,row in enumerate(result['commands']):
        assert row['index']==index and row['attempted'] and row['known_return'] and row['exit_code']==0
        for key in ('stdout','stderr'):assert identity(row[key]['path'])==row[key]
        assert row['stderr']['bytes']==0
    commands=result['commands'];assert len(commands)==17
    assert commands[0]['argv']==[result['tools']['cc']['path'],'-O2','-fPIC','-ffreestanding',
        '-fno-builtin','-fno-stack-protector','-Wall','-Wextra','-Werror',
        '-Dnative_disk_init_anon_init='+native.author.TERMINAL,'-c',str(FIXTURE),'-o',result['fixture']['object']['path']]
    for index,name in enumerate(EDITS):
        target=Path(result['controls'][name]['object']['path']).read_bytes()
        for command in commands[1+2*index:3+2*index]:
            assert command['argv']==[built['compiler']['path']] and command['empty_PATH']
            assert command['input_sha256']==sha(source_for(name))
            assert Path(command['stdout']['path']).read_bytes()==target
    for index,name in enumerate(('correct','full-width-provider-probe',*EDITS)):
        row=commands[7+2*index];linked=result['libraries'][name]['library']['path']
        assert row['argv'][:-4]==[result['tools']['ld']['path'],'-shared','--no-undefined','-Bsymbolic',
            '-z','noexecstack','--build-id=none','-o',linked]
        assert len(set(row['argv'][-4:]))==4 and all(item.startswith('/proc/self/fd/') for item in row['argv'][-4:])
        assert commands[8+2*index]['argv']==[result['tools']['nm']['path'],'-u',linked]
        assert commands[8+2*index]['stdout']['bytes']==0
    assert identity(result['journal']['path'])==result['journal']
    events=[json.loads(line) for line in Path(result['journal']['path']).read_text().splitlines()]
    plan=plans();assert len(events)==3*len(plan)==3*len(result['observations'])
    for index,(row,case) in enumerate(zip(result['observations'],plan,strict=True)):
        assert row['id']==case['id'] and row['library']==case['library'] and tuple(row['lengths'])==case['lengths']
        assert row['terminal_status']==case['terminal_status'] and row['payload']==case['payload'] and row['wrong_control']==case['wrong_control']
        before=tuple(ordinary.read_root(item) for item in row['before']);after=tuple(ordinary.read_root(item) for item in row['after'])
        assert before==case['before'] and row['full_loaded_text_reread']
        ranges=[tuple(pair) for pair in row['allocation_ranges']]
        assert ranges==sorted((at-32,at+len(raw)+32) for at,raw in zip(row['addresses'],before,strict=True))
        assert all(left[1]<=right[0] for left,right in zip(ranges,ranges[1:]))
        expected=prediction(case,row['addresses']);actual=(row['status'],after,row['fixture_observations'])
        assert (actual!=expected) if case['wrong_control'] else (actual==expected)
        group=events[3*index:3*index+3]
        assert [event['stage'] for event in group]==['attempt','return','observation'] and all(event['id']==row['id'] for event in group)
        assert group[0]['before']==row['before'] and group[0]['lengths']==list(case['lengths']) and group[0]['library']==case['library']
        assert group[1]['status']==row['status'] and group[2]['observation']==json.loads(json.dumps(row))
    assert set(result['calls'].values())=={len(plan)}
    assert result['correct_calls']==sum(not case['wrong_control'] for case in plan)
    assert result['wrong_controls_detected']==[case['library'] for case in plan if case['wrong_control']]
    assert result['actual_fixture_calls']==sum(row['fixture_observations'][0] for row in result['observations'])
    assert result['new_hia_object_compiler_invocations']==6
    assert {name:row for name,row in native.vm.tree_inventory(output).items() if name!='report.json'}==result['artifacts']
    assert result['actual_privileged_provider_calls']==result['guest_executions']==0
    assert result['initializer_is_explicit_host_fixture'] and not result['default_runtime_adopted'] and result['full_linux_acceptance']=='HOLD'
    return result

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build-report',type=Path);parser.add_argument('--replay-report',type=Path)
    parser.add_argument('--output',type=Path);args=parser.parse_args()
    if args.replay_report:result=verify(json.loads(args.replay_report.read_bytes()))
    else:
        assert args.build_report and args.output;result=campaign(args.build_report,args.output)
    print(json.dumps(dict(status=result['status'],calls=result['calls'],correct_calls=result['correct_calls'],
        detected_controls=len(result['wrong_controls_detected']),actual_fixture_calls=result['actual_fixture_calls'],
        actual_privileged_provider_calls=0,new_calls_during_replay=0 if args.replay_report else None)))

if __name__=='__main__':main()
