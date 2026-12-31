#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Read exact component builds and replay observations without target calls."""
from __future__ import annotations
import json,os,subprocess,sys,tempfile
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
import build_disk_init_uname_runtime107_v1 as base
import disk_init_umask_frame_v1_build as route_build
import disk_init_fs_umask_boot_v1_build_support as init_build
import test_disk_init_fs_umask_boot_v1 as init_test
import test_fs_umask_frame_v1 as frame_test
ROOT=Path(__file__).resolve().parents[1]
identity,sha,require,same,checked,read=base.identity,base.sha,base.require,base.same,base.checked,base.read

STATIC_READER = r'''
import hashlib,importlib,json,sys
from pathlib import Path
assert '__file__' not in globals() and not sys.flags.optimize
kind,root_name,report_name=sys.argv[1:]
root=Path(root_name).resolve(strict=True);path=Path(report_name).resolve(strict=True)
sys.path[:0]=[str(root/'tools'),str(root/'tests')]
names={'route':'disk_init_umask_frame_v1_build',
       'initializer':'disk_init_fs_umask_boot_v1_build_support',
       'frame':'test_fs_umask_frame_v1'}
name=names[kind]
module=importlib.import_module(name)
assert Path(module.ROOT).resolve()==root
raw=path.read_bytes();report=json.loads(raw)
if kind=='frame':module.verify_build(report)
else:module.verify(report)
if kind=='initializer':
    assert set(report['source_inputs'])=={str(p.relative_to(root)) for p in module.source_paths()}
assert path.read_bytes()==raw
def digest(data):return hashlib.sha256(data).hexdigest()
def ident(filename):
    p=Path(filename).resolve(strict=True);data=p.read_bytes()
    return dict(path=str(p),bytes=len(data),sha256=digest(data))
if kind=='route':objects=[report['native']['object_sha256']]
else:objects=[m['objects'][r]['object_sha256'] for n,m in sorted(report['modules'].items()) for r in sorted(m['objects'])]
inputs=json.dumps(report['source_inputs'],sort_keys=True,separators=(',',':')).encode()
print(json.dumps(dict(schema='heptakernel.runtime109-component-static-readback.v1',status='PASS',kind=kind,
    report=ident(path),verifier=ident(module.__file__),source_root=str(root),source_input_count=len(report['source_inputs']),
    source_inputs_sha256=digest(inputs),object_sha256=objects,new_native_calls=0,new_hia_compiler_invocations=0),
    sort_keys=True,separators=(',',':')))
'''

def static_readback(kind,path,built):
    """Use the frozen verifier in its own original import context."""
    modules={'route':route_build,'initializer':init_build,'frame':frame_test}
    module=modules[kind];path=Path(path).resolve(strict=True)
    before=dict(report=identity(path),verifier=identity(module.__file__),python=identity(sys.executable),
                reader=identity(__file__))
    command=[str(Path(sys.executable).resolve()),'-I','-S','-B','-c',STATIC_READER,kind,str(ROOT),str(path)]
    environment=dict(PATH=os.defpath,LC_ALL='C',LANG='C',TMPDIR=str(Path(tempfile.gettempdir()).resolve()))
    process=subprocess.run(command,cwd=ROOT,env=environment,capture_output=True,timeout=180)
    require(len(process.stdout)<=32768 and len(process.stderr)<=32768,'Static component reader output limit')
    require(process.returncode==0 and not process.stderr,
            'Static '+kind+' reader failed: '+process.stderr.decode('utf-8',errors='replace')[:8192])
    observed=json.loads(process.stdout)
    if kind=='route':objects=[built['native']['object_sha256']]
    else:objects=[m['objects'][r]['object_sha256'] for n,m in sorted(built['modules'].items()) for r in sorted(m['objects'])]
    expected=dict(schema='heptakernel.runtime109-component-static-readback.v1',status='PASS',kind=kind,
        report=before['report'],verifier=before['verifier'],source_root=str(ROOT),source_input_count=len(built['source_inputs']),
        source_inputs_sha256=sha(json.dumps(built['source_inputs'],sort_keys=True,separators=(',',':')).encode()),
        object_sha256=objects,new_native_calls=0,new_hia_compiler_invocations=0)
    same(observed,expected,'Static component reader metadata differs')
    same(before,dict(report=identity(path),verifier=identity(module.__file__),python=identity(sys.executable),
                     reader=identity(__file__)),'Static component inputs changed')
    return dict(**observed,python=before['python'],reader=before['reader'],reader_code_sha256=sha(STATIC_READER.encode()),
                stdout_sha256=sha(process.stdout),stderr_sha256=sha(process.stderr),exit_code=0)

def decode(value):
    if isinstance(value,dict):
        if set(value)=={'hex'}:
            raw=bytes.fromhex(value['hex']);require(raw.hex()==value['hex'],'Noncanonical bytes');return raw
        return {k:decode(v) for k,v in value.items()}
    if isinstance(value,list):return tuple(decode(v) for v in value)
    return value

def initializer_evidence(path,built):
    report=read(path)
    require(report['schema']=='heptakernel.disk-init-fs-umask-boot-native.v1' and report['status']=='PASS',
            'Need actual initializer execution')
    same(report['library'],built['modules']['correct']['library'],'Wrong initializer library')
    checked(report['library']);checked(report['test_driver'])
    same(report['test_driver'],identity(init_test.__file__),'Initializer driver changed')
    rows={n:decode(json.loads(checked(report[n]['evidence'])))
          for n in ('literal','retained','protected','negative_controls')}
    cases=init_test.cases();literal=rows['literal']
    require(literal['calls']==len(literal['rows'])==len(cases)==545,'Literal inventory differs')
    for wanted,row in zip(cases,literal['rows'],strict=True):
        same((row['id'],row['before'],row['lengths']),
             (wanted['id'],wanted['before'],wanted['lengths']),'Initializer supplied input differs')
        same((row['status'],row['after']),init_test.expected(row['before'],row['lengths']),
             'Initializer saved observation differs')
    retained=rows['retained'];require(retained['calls']==len(retained['rows'])==8,'Retained steps missing')
    require(retained['caller_allocated_lifetimes']==2 and retained['retained_allocations'] is True,'Lifetimes differ')
    at=0
    for lifetime in ('A','B'):
        state=(bytes(64),bytes(112))
        for step in range(4):
            if step==2:
                state=(init_test.put(init_test.put(init_test.put(state[0],32,17),40,511),56,(1<<64)-1),state[1])
            if step==3:state=(state[0],init_test.put(state[1],104,0x0102030405060708))
            row=retained['rows'][at];at+=1
            same((row['id'],row['before'],row['lengths']),(f'{lifetime}-{step}',state,(64,112)),
                 'Retained initializer predecessor differs')
            wanted=init_test.expected(state);same((row['status'],row['after']),wanted,'Retained initializer result differs')
            state=row['after']
    guards=rows['protected']
    selected=('zero-success','already-initialized','dirty-0-0-1','dirty-0-63-128','dirty-1-0-1','dirty-1-111-255')
    allocated=tuple(dict(id=name,placement=side,wait_status=0) for side in ('start','end') for name in selected)
    raw=tuple(dict(id=case['id'],lengths=case['lengths'],wait_status=0) for case in cases if case['lengths']!=(64,112))
    same(guards,dict(allocated_calls=12,raw_shape_calls=14,allocated_rows=allocated,raw_rows=raw),
         'Protected identities, order, shapes or child statuses differ')
    require(all(type(r['wait_status']) is int for r in (*guards['allocated_rows'],*guards['raw_rows'])),
            'Protected child status is not an integer')
    wrong=rows['negative_controls'];require(wrong['modules']==len(wrong['rows'])==5,'Controls missing')
    require({r['name'] for r in wrong['rows']}==set(built['modules'])-{'correct'},'Control identities differ')
    case_map={r['id']:(i,r) for i,r in enumerate(cases)}
    for row in wrong['rows']:
        same(row['library'],built['modules'][row['name']]['library'],'Control library changed')
        witness=row['detected'];index,case=case_map[witness['case']]
        same((witness['before'],witness['lengths']),(case['before'],case['lengths']),'Control input differs')
        same(witness['expected'],init_test.expected(case['before'],case['lengths']),'Control oracle differs')
        require(witness['observed']!=witness['expected'] and row['calls']==index+1,'Missing control witness')
    require(wrong['calls']==sum(r['calls'] for r in wrong['rows'])==257,'Control count differs')
    summaries={'literal':dict(calls=545),'retained':dict(calls=8),
        'protected':dict(allocated_calls=12,raw_shape_calls=14),'negative_controls':dict(modules=5,calls=257)}
    for name,counts in summaries.items():
        same(report[name],dict(evidence=report[name]['evidence'],**counts),'Initializer host section counts differ')
    require(report['native_init_calls']==545+8+12+14==579 and report['incorrect_init_calls']==257,'Native totals differ')
    require(report['route_calls']==report['guest_executions']==0 and report['default_runtime_adopted'] is False
            and report['full_linux_acceptance']=='HOLD','Initializer scope differs')
    return dict(execution_report=identity(path),build_report=report['build_report'],
        correct_native_calls=579,incorrect_native_calls=257,recorded_observations_replayed=553,
        library=report['library'],new_native_calls=0)

def frame_evidence(path,build_path,built):
    report=read(path)
    require(report['schema']=='heptakernel.fs-umask-frame-v1.execution.v1' and report['status']=='PASS'
            and report['mode']=='native','Need actual frame execution')
    require(report['build_report_sha256']==identity(build_path)['sha256'],'Frame build/execution binding differs')
    correct=built['modules']['correct']
    require(report['library_sha256']==correct['library']['sha256'],'Wrong executed frame library')
    require(report['source_sha256']==sha((ROOT/'src/fs_umask_frame_v1.hepta').read_bytes()),'Frame source differs')
    literal,retained=frame_test.campaign()
    same(report['cases'],literal,'Frame observations differ');same(report['retained'],retained,'Retained frames differ')
    case_map={n:(i,b,l) for i,(n,b,l) in enumerate(frame_test.cases())}
    controls=report['controls']
    require(len(controls)==3 and {r['name'] for r in controls}==set(built['modules'])-{'correct'},'Frame controls differ')
    for row in controls:
        require(row['library_sha256']==built['modules'][row['name']]['library']['sha256'],'Wrong control library')
        witness=row['witness'];index,before,lengths=case_map[witness['case']]
        same(witness['before'],[b.hex() for b in before],'Frame control input differs')
        expected=frame_test.reference(*before,lengths=lengths)
        same((witness['expected_status'],witness['expected']),
             (expected[0],[b.hex() for b in expected[1]]),'Frame control oracle differs')
        require((witness['actual_status'],witness['observed'])!=(witness['expected_status'],witness['expected'])
                and row['actual_calls']==index+1,'Missing frame control witness')
    require(report['case_count']==197 and report['retained_calls']==7 and report['actual_native_calls']==204,
            'Frame correct-call totals differ')
    require(report['actual_control_calls']==sum(r['actual_calls'] for r in controls)==55,'Control call total differs')
    require(report['actual_guest_executions']==0 and report['default_runtime_integrated'] is False
            and report['full_linux_acceptance']=='HOLD','Frame scope differs')
    return dict(execution_report=identity(path),build_report=identity(build_path),correct_native_calls=204,
        incorrect_native_calls=55,recorded_observations_replayed=204,library=correct['library'],new_native_calls=0)

def components(inputs):
    route=read(inputs['route']['path']);route_static=static_readback('route',inputs['route']['path'],route)
    require(route['status']=='COMPILED' and route['identical_native_compiles']==2,'Route not double compiled')
    init_execution=read(inputs['initializer']['path']);checked(init_execution['build_report'])
    initializer=read(init_execution['build_report']['path'])
    init_static=static_readback('initializer',init_execution['build_report']['path'],initializer)
    core_lock=read(ROOT/'compatibility/hia-toolchain-lock.json')
    require(initializer['compilers']['core']['sha256']==core_lock['compiler_sha256'],'Initializer Core differs')
    frame=read(inputs['frame_build']['path']);frame_static=static_readback('frame',inputs['frame_build']['path'],frame)
    evidence=dict(route=dict(build_report=inputs['route'],object_sha256=route['native']['object_sha256'],
                             correct_native_calls=0,route_host_calls=0,static_readback=route_static),
        initializer=dict(**initializer_evidence(inputs['initializer']['path'],initializer),static_readback=init_static),
        frame=dict(**frame_evidence(inputs['frame_execution']['path'],inputs['frame_build']['path'],frame),static_readback=frame_static))
    parts=[route['native'],initializer['native'],frame['modules']['correct']['objects']['frame'],
           frame['modules']['correct']['objects']['owner']]
    return route,initializer,frame,parts,evidence

def compiler_bindings(baseline,route,initializer,frame):
    retained=base.ancestors(baseline)[2]['native']['compiler_identities']
    require(route['compiler']['sha256']==retained['user_views']['sha256'],'Route compiler differs from baseline')
    require(initializer['compilers']['disjoint']['sha256']==frame['compilers']['disjoint']['sha256']
            ==retained['disjoint']['sha256'],'Ordinary compiler differs from baseline')
    require(initializer['compilers']['core']['sha256']==frame['compilers']['core']['sha256']
            ==retained['core']['sha256'],'Core compiler differs from baseline')
    return dict(user_views=retained['user_views']['sha256'],disjoint=retained['disjoint']['sha256'],
                core=retained['core']['sha256'])
