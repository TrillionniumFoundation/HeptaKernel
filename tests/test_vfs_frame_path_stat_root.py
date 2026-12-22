#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Independent frame transitions, real native execution, and saved-trace replay."""
from __future__ import annotations
import argparse
from collections import Counter
from contextlib import ExitStack
import ctypes as C
import gzip
import json
from pathlib import Path
import platform
import random
import struct
import sys
import unittest

if sys.flags.optimize or not __debug__:
    raise SystemExit('Root path-stat frame tests require assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import author_vfs_frame_path_stat_root as author
import test_x86_vfs_path_stat_root as component
import disk_init_path_stat_support as legacy
import disk_init_getcwd_support as cwd
from disk_init_newfstatat_support import qualify_frame_newfstatat
from disk_init_fstat_support import qualify_frame_fstat
from disk_init_process_host_support import qualify_process
import ext2_vfs_host_support as host
import usercopy_syscall_support as raw
import vfs_unified_dispatch_support as model_api
from test_ext2_vfs_bridge import sequence

MASK=component.MASK
FRAME_BYTES,USER_BYTES,CONTEXT_BYTES=160,4096,13712
ROOT_BYTES=(FRAME_BYTES,USER_BYTES,CONTEXT_BYTES)
PACKET_AT,ARENA_AT,STATE_AT,SAVED_AT,ADAPTER_AT,PROCESS_AT=96,320,4512,13536,13664,13680
words,capture,captured=legacy.words,legacy.capture,cwd.captured_frame


def expected(frame,user,context,lengths=ROOT_BYTES):
    """Predict complete raw-frame, page, packet, saved state, and result bytes."""
    before=tuple(map(bytes,(frame,user,context)))
    def refused(status,after,phase):
        return dict(status=status,after=after,phase=phase,component_invoked=False,
                    metadata_published=False,value=None)
    if tuple(lengths)!=ROOT_BYTES:return refused(1,before,'shape')
    author.require(tuple(map(len,before))==ROOT_BYTES,'Complete logical frame roots required')
    if any(context[PROCESS_AT:]):return refused(17,before,'stopped-process')
    staged=bytearray(context);staged[ADAPTER_AT:PROCESS_AT]=bytes(16)
    status,saved=capture(frame)
    if status:return refused(status,(before[0],before[1],bytes(staged)),'capture')
    author.require(int.from_bytes(saved[:8],'little')&0xffffffff in (4,6),'Root stat frame oracle scope')
    packet=saved+before[2][:PACKET_AT]
    wanted=component.expected(packet,before[1],before[2][STATE_AT:SAVED_AT])
    author.require(wanted['after'][0]==packet and wanted['after'][2]==before[2][STATE_AT:SAVED_AT],
                   'Component oracle changed immutable metadata inputs')
    value=wanted['status'];staged[PACKET_AT:ARENA_AT]=packet
    staged[SAVED_AT:ADAPTER_AT]=saved;staged[ADAPTER_AT:PROCESS_AT]=words(1,value)
    after=(before[0][:112]+words(value)+before[0][120:],wanted['after'][1],bytes(staged))
    return dict(status=0,after=after,phase=wanted['phase'],component_invoked=True,
                metadata_published=wanted['publication'],value=value,
                signed_value=wanted['signed_status'],inode=wanted.get('inode'))


def from_component(case,rng):
    q,user,state=case.before
    author.require(tuple(map(len,case.before))==(224,4096,9024),'Component fixture root shape')
    registers=dict(zip(legacy.SAVED_ORDER,struct.unpack('<16Q',q[:128])))
    frame,saved=captured(registers)
    author.require(capture(frame)==(0,saved) and saved[:8]==q[:8] and saved[24:40]==q[24:40],
                   'Frame capture changed syscall/path/output')
    context=q[128:]+rng.randbytes(224+4192)+state+rng.randbytes(144)+bytes(32)
    return dict(group=case.group,label=case.group+':'+case.label,before=(frame,user,context),
        lengths=ROOT_BYTES,known_status=0,known_value=case.known_status&MASK,
        known_inode=case.known_inode)


def fixtures():
    rng=random.Random(0x524f4f5453544154)
    for case in component.fixtures():
        q,user,state=case.before
        if tuple(map(len,case.before))!=(224,4096,9024) or component.old.word(q,0)&0xffffffff not in (4,6):continue
        # RCX, R11, and RSP must satisfy raw-frame admission. Arbitrary standalone
        # values for those registers are replaced by the capture controls below.
        if case.group=='ignored-register' and int(case.label.split('-')[-1]) in (104,112,120):continue
        yield from_component(case,rng)
    for nr in (4,6):
        case=from_component(component.old.fixture('outer',str(nr),nr=nr,name=b'/\0',known_status=0,known_inode=3),rng)
        frame,user,context=case['before']
        for root in range(3):
            for delta in (-1,1):
                lengths=list(ROOT_BYTES);lengths[root]+=delta
                yield dict(case,group='outer-shape',label=f'outer-shape:{nr}-{root}-{delta}',
                           lengths=tuple(lengths),known_status=1,known_value=None,known_inode=None)
        for offset,value,status in ((128,0x18,3),(152,0x10,3),(120,0,4),(144,0,4),
            (120,1<<47,4),(144,1<<47,4),(136,2,5),(136,0x80000202,5),(96,0,6),(32,0,6)):
            changed=bytearray(frame);struct.pack_into('<Q',changed,offset,value)
            yield dict(case,group='outer-capture',label=f'outer-capture:{nr}-{offset}-{value}',
                       before=(bytes(changed),user,context),known_status=status,known_value=None,known_inode=None)
        for word in range(4):
            for value in (1,2,MASK):
                changed=bytearray(context);struct.pack_into('<Q',changed,PROCESS_AT+8*word,value)
                yield dict(case,group='stopped-process',label=f'stopped-process:{nr}-{word}-{value}',
                    before=(frame,user,bytes(changed)),known_status=17,known_value=None,known_inode=None)


def check_known(case,wanted):
    author.require(wanted['status']==case['known_status'],'Frame status differs: '+case['label'])
    author.require(wanted['value']==case['known_value'],'Frame metadata value differs: '+case['label'])
    if case['known_inode'] is not None:
        author.require(wanted.get('inode')==case['known_inode'],'Frame metadata inode differs: '+case['label'])


class FrameRootStatTests(unittest.TestCase):
    maxDiff=1200

    @classmethod
    def setUpClass(cls):cls.source,cls.contract=author.compose()

    def test_complete_inverse_and_unchanged_predecessor(self):
        self.assertEqual(author.check(),self.contract)
        self.assertEqual(author.undo(self.source),author.OLD_SOURCE.read_bytes())
        self.assertEqual(self.contract['shape']['functions'],79)
        self.assertEqual(self.contract['source_lineage']['unrelated_functions_unchanged'],50)
        self.assertEqual(self.contract['source_counts']['public_abi_records'],6)
        self.assertEqual(self.contract['source_counts']['external_call_sites'],6)
        self.assertFalse(self.contract['runtime_integrated'])

    def test_complete_embedded_owner_and_retained_functions(self):
        old,new=author.bodies();available=author.functions(self.source)
        self.assertEqual(self.source.count(new),1);self.assertNotIn(old,self.source)
        self.assertEqual(self.source.count(author.AFTER),1)
        for name,body in author.functions(new).items():self.assertEqual(available[name],body)
        original=author.functions(author.OLD_SOURCE.read_bytes())
        for name in self.contract['source_lineage']['complete_unchanged_functions']:
            self.assertEqual(available[name],original[name])

    def test_partial_or_extra_source_changes_are_rejected(self):
        for altered in (self.source.replace(author.AFTER,author.BEFORE,1),self.source+b'\n',
                        self.source.replace(b'"value":96',b'"value":97',1)):
            with self.subTest(digest=author.sha(altered)):
                with self.assertRaises(ValueError):author.undo(altered)

    def test_all_frame_fixtures_have_independent_known_results(self):
        cases=tuple(fixtures());self.assertEqual(len(cases),566)
        self.assertEqual(len({case['label'] for case in cases}),len(cases))
        counts=Counter()
        for case in cases:
            wanted=expected(*case['before'],case['lengths']);check_known(case,wanted)
            counts['requests']+=wanted['component_invoked'];counts['publications']+=wanted['metadata_published']
            self.assertEqual(wanted['after'][2][ARENA_AT:SAVED_AT],case['before'][2][ARENA_AT:SAVED_AT])
        self.assertEqual(counts,dict(requests=510,publications=440))

    def test_old_and_new_root_route_expectations_are_separate(self):
        rng=random.Random(17)
        for nr in (4,6):
            for name in (b'/\0',b'///\0',b'//alpha\0'):
                case=from_component(component.old.fixture('route',str((nr,name)),nr=nr,name=name,
                    known_status=0,known_inode=1 if b'alpha' in name else 3),rng)
                current=expected(*case['before']);old=legacy.expected_frame_path_stat(*case['before'])
                self.assertEqual(current['value'],0);self.assertEqual(old['value'],(-95)&MASK)
                self.assertNotEqual(current['after'],old['after'])

    def test_outer_refusals_retain_the_original_frame_contract(self):
        for case in fixtures():
            if case['known_status']==0:continue
            wanted=expected(*case['before'],case['lengths'])
            original=legacy.expected_frame_path_stat(*case['before'],case['lengths'])
            self.assertEqual(wanted['status'],original['status'],case['label'])
            self.assertEqual(wanted['after'],original['after'],case['label'])


def qualify_router(execute,rng,report):
    """Reuse the unchanged syscall sequence and independent whole-state model."""
    for variant in ('populated','empty-first'):
        alpha=rng.randbytes(2399) if variant=='populated' else b''
        model=host.imported_model(alpha,rng.randbytes(3073));state=host.canonical(model)
        context=host.namespace()+b'\xa3'*224+b'\xc6'*4192+state+b'\x5b'*128+b'\x8d'*16+bytes(32)
        for label,nr,rdi,rsi,rdx,r10 in sequence():
            if label=='unsupported':nr=9999
            registers={name:rng.getrandbits(64) for name in raw.SAVED_ORDER}
            registers.update(rax=nr,rdi=rdi,rsi=rsi,rdx=rdx,r10=r10)
            frame,saved=captured(registers)
            user=bytearray(rng.randbytes(4096));user[32:40]=b'alpha\0\0\0';user[64:72]=b'beta\0\0\0\0'
            value,packet,arena,state=model_api.model_result(model,saved+host.namespace(),bytes(user)+context[4416:4512],state)
            wanted_context=host.namespace()+packet+arena+state+saved+words(1,value)+bytes(32)
            wanted=(frame[:112]+words(value)+frame[120:],arena[:4096],wanted_context)
            actual=execute('router-'+variant+':'+label,frame,bytes(user),context,0,wanted)
            context=actual[2];report['ordinary_calls']+=1


def empty_summary():
    return dict(candidate_native_calls=0,legacy_control_native_calls=0,ordinary_calls=0,
        identity_calls=0,exit_calls=0,cleanup_refusals=0,stopped_refusals=0,
        complete_root_bytes_compared=0,canary_bytes_compared=0)


def campaign(execute,report):
    """One deterministic oracle campaign shared by execution and saved replay."""
    groups=Counter();values=Counter();publications=requests=0
    for case in fixtures():
        wanted=expected(*case['before'],case['lengths']);check_known(case,wanted)
        execute('root-stat-'+case['label'],*case['before'],wanted['status'],wanted['after'],case['lengths'])
        groups[case['group']]+=1;publications+=wanted['metadata_published'];requests+=wanted['component_invoked']
        if wanted['value'] is not None:values[str(wanted['signed_value'])]+=1
    report['root_stat']=dict(frame_calls=sum(groups.values()),metadata_requests=requests,
        stat_publications=publications,errno_returns=requests-publications,
        outer_refusals=sum(groups.values())-requests,groups=dict(groups),signed_metadata_returns=dict(values))
    rng=random.Random(0x524f4f544652414d);paired=[]
    for nr in (4,6):
        for name in (b'/\0',b'///\0',b'//alpha\0'):
            case=from_component(component.old.fixture('paired',str((nr,name)),nr=nr,name=name,
                known_status=0,known_inode=1 if b'alpha' in name else 3),rng)
            wanted=expected(*case['before']);old=legacy.expected_frame_path_stat(*case['before'])
            assert wanted['value']==0 and old['value']==(-95)&MASK
            execute('paired-current-'+case['label'],*case['before'],wanted['status'],wanted['after'])
            execute('paired-legacy-'+case['label'],*case['before'],old['status'],old['after'],graph='legacy_control')
            paired.append(dict(number=nr,pathname_hex=name.hex(),old_result=-95,candidate_result=0,
                               complete_roots_compared=True))
    report['paired_legacy_route_controls']=paired
    qualify_router(execute,rng,report)
    qualify_process(execute,rng,report,captured)
    qualify_frame_fstat(execute,rng,report,captured)
    qualify_frame_newfstatat(execute,rng,report,captured)
    cwd.qualify_frame_getcwd(execute,rng,report,captured)


def build_legacy_control(build,built,output):
    output.mkdir();objects=output/'objects';objects.mkdir()
    compiler=Path(built['compiler_identities']['disjoint']['path'])
    row=build.native.strict.compile_twice(compiler,objects,'legacy-frame',author.OLD_SOURCE.read_bytes())
    paths=built['graph']['object_paths'][:-1]+[row['path']]
    hashes=built['graph']['object_sha256'][:-1]+[row['object_sha256']]
    admission=output/'admission';admission.mkdir()
    admitted=build.native.admit_and_link(Path(built['compiler_identities']['core']['path']),admission,
        list(map(Path,paths)),exported=author.EXPORT,expected_object_sha256=hashes)
    control=dict(source=build.identity(author.OLD_SOURCE),object=build.compilation_evidence(row),
        graph=dict(object_paths=paths,object_sha256=hashes,**admitted),
        shared_library=build.identity(admitted['linked']['path']),
        gate_files={name:build.identity(admission/name) for name in ('bundle.bin','gate-output.bin','gate-workspace.bin')},
        unchanged_provider_objects=25,old_frame_source_unchanged=True)
    verify_legacy_control(build,built,control);build.write_json(output/'report.json',control)
    return control


def verify_legacy_control(build,built,control):
    assert control['source']==build.identity(author.OLD_SOURCE)
    evidence=control['object'];row=evidence['native'];raw=Path(row['path']).read_bytes()
    assert build.sha(raw)==row['object_sha256'] and row['compiler_sha256']==built['compiler_identities']['disjoint']['sha256']
    assert row['source_sha256']==control['source']['sha256'] and row['empty_PATH_identical_compiles']==2
    assert build.identity(evidence['source']['path'])==evidence['source']
    assert Path(evidence['source']['path']).read_bytes()==author.OLD_SOURCE.read_bytes()
    assert len(evidence['compile_outputs'])==2
    for item in evidence['compile_outputs']:
        assert build.identity(item['path'])==item and Path(item['path']).read_bytes()==raw
    text=build.elf(raw)['sections']['.text']['data']
    assert (len(text),build.sha(text))==(row['text_bytes'],row['text_sha256'])
    assert build.abi_records(Path(row['path']))==row['abi']
    graph=control['graph'];assert graph['object_paths']==built['graph']['object_paths'][:-1]+[row['path']]
    assert graph['object_sha256']==built['graph']['object_sha256'][:-1]+[row['object_sha256']]
    gate=graph['prelink'];assert (gate['code'],gate['objects'],gate['records'],gate['relocations'])==(0,26,62,42)
    assert gate['admitted_object_sha256']==graph['object_sha256']
    assert gate['immutable_link_inputs'] and gate['complete_readonly_input_unchanged']
    for name,field in (('bundle.bin','input_sha256'),('gate-output.bin','output_sha256'),('gate-workspace.bin','workspace_sha256')):
        item=control['gate_files'][name]
        assert build.identity(item['path'])==item and item['sha256']==gate[field]
    assert Path(control['gate_files']['bundle.bin']['path']).read_bytes()==build.bundle(
        [Path(path).read_bytes() for path in graph['object_paths']])
    library=control['shared_library'];assert build.identity(library['path'])==library
    assert library['path']==graph['linked']['path'] and library['sha256']==graph['linked']['shared_sha256']
    assert graph['linked']['bindings']==build.linked_bindings(graph['object_paths'],library['path'])
    assert build.closure(graph['object_paths'])==built['closure']


def source_snapshot(build):
    sources={}
    for module in tuple(sys.modules.values()):
        filename=getattr(module,'__file__',None)
        if filename:
            path=Path(filename).resolve()
            if path.is_relative_to(ROOT) and path.is_file():sources[str(path)]=build.identity(path)
    return sources


def guarded(payload,index):
    tag=31+index*59
    return bytes((tag+7*i)%256 for i in range(64))+payload+bytes((tag+151+11*i)%256 for i in range(64))


def trace_row(label,graph,lengths,status,before,after,before_guarded,after_guarded,actual_status):
    return dict(label=label,graph=graph,lengths=list(lengths),actual_status=actual_status,
        expected_status=status,before=[value.hex() for value in before],after=[value.hex() for value in after],
        before_guarded=[value.hex() for value in before_guarded],after_guarded=[value.hex() for value in after_guarded],
        canaries_unchanged=all(value==guarded(payload,index) for index,(value,payload) in enumerate(zip(after_guarded,after))))


def add_observation(report,graph,after):
    author.require(graph in ('candidate','legacy_control'),'Unknown native graph selection')
    report[graph+'_native_calls']+=1
    report['complete_root_bytes_compared']+=sum(map(len,after));report['canary_bytes_compared']+=384


def replay_trace(trace_path):
    """Recompute every expected call and compare complete serialized guarded roots."""
    replayed=empty_summary()
    with gzip.open(trace_path,'rt',encoding='utf-8') as trace:
        def execute(label,frame,user,context,status,wanted,lengths=ROOT_BYTES,*,graph='candidate'):
            before=(frame,user,context);line=trace.readline()
            author.require(bool(line),'Saved trace is truncated: '+label)
            row=json.loads(line)
            expected_row=trace_row(label,graph,lengths,status,before,wanted,
                tuple(guarded(value,i) for i,value in enumerate(before)),
                tuple(guarded(value,i) for i,value in enumerate(wanted)),status)
            author.require(author.encoded(row)==author.encoded(expected_row),'Saved frame trace differs: '+label)
            add_observation(replayed,graph,wanted);return wanted
        campaign(execute,replayed)
        author.require(not trace.read(),'Saved trace has unexpected trailing calls')
    return replayed


def verify_saved(report_path):
    import vfs_frame_path_stat_root_build_support as build
    report_path=Path(report_path).resolve();report=json.loads(report_path.read_bytes())
    author.require(report.get('schema')=='heptakernel.native-vfs-frame-path-stat-root-host.v1' and
                   report.get('status')=='PASS','Expected completed root-stat frame host report')
    for key in ('runtime_integrated','actual_runtime_graph','guest_executions','privileged_executions'):
        author.require(report[key] in (False,0),'Native frame report scope differs')
    author.require(report['full_linux_acceptance']=='HOLD' and report['no_python_native_provider_stubs'],
                   'Native frame qualification scope differs')
    receipt=report['build_report'];author.require(build.identity(receipt['path'])==receipt,'Build receipt changed')
    built=json.loads(Path(receipt['path']).read_bytes());author.require(built['status']=='COMPILED','Incomplete frame build')
    build.verify(built);verify_legacy_control(build,built,report['legacy_control'])
    sources=report['source_inputs']
    author.require(set(source_snapshot(build))<=set(sources),'Transitive oracle source omitted')
    for path,item in sources.items():
        author.require(build.identity(path)==item,'Oracle source changed: '+path)
        archived=Path(report['output'])/'inputs'/Path(path).relative_to(ROOT)
        author.require(build.sha(archived.read_bytes())==item['sha256'],'Archived oracle source changed')
    author.require(set(report['frozen_graphs'])=={'candidate','legacy_control'},'Frozen graph inventory differs')
    for name,selected in (('candidate',built),('legacy_control',report['legacy_control'])):
        frozen=report['frozen_graphs'][name]
        author.require(frozen==dict(object_sha256=selected['graph']['object_sha256'],object_seals=15,
            library_sha256=selected['shared_library']['sha256'],library_seals=15,
            complete_linked_text_bound_to_snapshots=True),'Frozen native graph identity differs')
    trace=report['trace']
    author.require(Path(trace['path'])==Path(report['output'])/'calls.jsonl.gz' and
                   build.identity(trace['path'])==trace,'Saved trace identity differs')
    replayed=replay_trace(trace['path'])
    for key,value in replayed.items():
        author.require(author.encoded(report[key])==author.encoded(value),'Saved campaign count/result differs: '+key)
    for key in ('complete_native_text_bound','complete_roots_and_canaries_compared',
                'loaded_text_unchanged','unchanged_non_stat_routes_exercised'):
        author.require(report[key] is True,'Missing completed frame qualification: '+key)
    return dict(status='PASS',saved_candidate_calls=replayed['candidate_native_calls'],
        saved_legacy_control_calls=replayed['legacy_control_native_calls'],
        verified_complete_root_bytes=replayed['complete_root_bytes_compared'],
        verified_canary_bytes=replayed['canary_bytes_compared'],new_native_calls=0,new_guest_executions=0)


def run_native(report_path,output):
    import vfs_frame_path_stat_root_build_support as build
    author.require(platform.machine().lower() in ('x86_64','amd64'),'Native host must be x86-64')
    report_path=Path(report_path).resolve();report_raw=report_path.read_bytes();built=json.loads(report_raw)
    author.require(built['status']=='COMPILED','A completed frame build is required');build.verify(built)
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    sources=source_snapshot(build)
    report=dict(schema='heptakernel.native-vfs-frame-path-stat-root-host.v1',status='FAIL',
        build_report=build.identity(report_path),source_inputs=sources,output=str(output),
        guest_executions=0,privileged_executions=0,actual_runtime_graph=False,
        runtime_integrated=False,full_linux_acceptance='HOLD',frozen_graphs={},**empty_summary())
    libraries=[];loaded=[]
    try:
        for path,item in sources.items():
            data=Path(path).read_bytes();author.require(build.sha(data)==item['sha256'],'Oracle source changed')
            target=output/'inputs'/Path(path).relative_to(ROOT);target.parent.mkdir(parents=True,exist_ok=True)
            target.write_bytes(data)
        control=build_legacy_control(build,built,output/'legacy-control');report['legacy_control']=control
        with ExitStack() as lifetime:
            functions={}
            for name,selected in (('candidate',built),('legacy_control',control)):
                objects=lifetime.enter_context(build.native.sealed_objects(selected['graph']['object_paths'],
                                                                           selected['graph']['object_sha256']))
                shared=lifetime.enter_context(build.native.sealed_objects([selected['shared_library']['path']],
                    [selected['shared_library']['sha256']]))
                author.require(build.linked_bindings(objects['paths'],shared['paths'][0])==selected['graph']['linked']['bindings'],
                               'Frozen native text differs from complete object snapshots')
                payload=shared['payloads'][0];parsed=build.elf(payload)
                library=C.CDLL(str(shared['paths'][0]));libraries.append(library)
                function=getattr(library,author.EXPORT);function.argtypes=[C.c_void_p,C.c_uint64]*3;function.restype=C.c_uint32
                base=C.cast(function,C.c_void_p).value-parsed['symbols'][author.EXPORT]['value'];text=parsed['sections']['.text']
                author.require(C.string_at(base+text['address'],text['size'])==text['data'],'Loaded native text changed')
                loaded.append((base+text['address'],text['data']));functions[name]=function
                report['frozen_graphs'][name]=dict(object_sha256=objects['sha256'],object_seals=objects['seals'],
                    library_sha256=shared['sha256'][0],library_seals=shared['seals'],complete_linked_text_bound_to_snapshots=True)
            with (output/'calls.jsonl.gz').open('wb') as raw_trace,gzip.GzipFile(fileobj=raw_trace,mode='wb',mtime=0) as trace:
                def execute(label,frame,user,context,status,wanted,lengths=ROOT_BYTES,*,graph='candidate'):
                    before=(frame,user,context);roots=[model_api.Root(value,31+index*59) for index,value in enumerate(before)]
                    intervals=[(root.pointer-64,root.pointer+root.length+64) for root in roots]
                    assert all(a[1]<=b[0] or b[1]<=a[0] for i,a in enumerate(intervals) for b in intervals[i+1:])
                    before_guarded=tuple(bytes(root.memory.raw) for root in roots)
                    assert before_guarded==tuple(guarded(value,i) for i,value in enumerate(before))
                    arguments=[value for root,length in zip(roots,lengths) for value in (root.pointer,length)]
                    actual_status=int(functions[graph](*arguments))
                    after_guarded=tuple(bytes(root.memory.raw) for root in roots)
                    actual=tuple(value[64:-64] for value in after_guarded)
                    row=trace_row(label,graph,lengths,status,before,actual,before_guarded,after_guarded,actual_status)
                    trace.write((json.dumps(row,sort_keys=True)+'\n').encode())
                    add_observation(report,graph,actual)
                    author.require(actual_status==status and actual==wanted and row['canaries_unchanged'],
                                   'Complete native frame mismatch: '+label)
                    return actual
                campaign(execute,report)
            for address,text in loaded:author.require(C.string_at(address,len(text))==text,'Loaded text changed during calls')
        build.verify(built);verify_legacy_control(build,built,control)
        author.require(report_path.read_bytes()==report_raw,'Build report changed during execution')
        for path,item in sources.items():author.require(build.identity(path)==item,'Native oracle source changed')
        report.update(status='PASS',trace=build.identity(output/'calls.jsonl.gz'),
            complete_native_text_bound=True,complete_roots_and_canaries_compared=True,
            loaded_text_unchanged=True,unchanged_non_stat_routes_exercised=True,no_python_native_provider_stubs=True)
        build.write_json(output/'report.json',report)
        verify_saved(output/'report.json')
    except BaseException as error:
        report.update(status='FAIL',error=repr(error));raise
    finally:build.write_json(output/'report.json',report)
    print(json.dumps({key:value for key,value in report.items() if key not in
        ('source_inputs','legacy_control','getcwd','newfstatat')},sort_keys=True))
    return report


if __name__=='__main__':
    if '--native-report' in sys.argv or '--verify-only' in sys.argv:
        parser=argparse.ArgumentParser(description=__doc__)
        mode=parser.add_mutually_exclusive_group(required=True)
        mode.add_argument('--native-report',type=Path);mode.add_argument('--verify-only',type=Path)
        parser.add_argument('--output',type=Path);args=parser.parse_args()
        if args.verify_only:
            if args.output:parser.error('--output is not accepted with --verify-only')
            print(json.dumps(verify_saved(args.verify_only),sort_keys=True))
        else:
            if not args.output:parser.error('--native-report requires --output')
            run_native(args.native_report,args.output)
    else:unittest.main()
