#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Native qualification of frozen glob_match and its bounded original-C wrapper."""
from __future__ import annotations
import argparse,ctypes as C,json,lzma,platform,subprocess,sys,traceback
from collections import Counter
from pathlib import Path
if not __debug__ or sys.flags.optimize:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import author_linux_glob_v1 as author
import check_linux_glob_v1_host_reference as reference_check
import linux_glob_v1_native_cases as cases
import linux_glob_v1_native_reference as reference
import linux_glob_v1_native_support as support
import linux_ucs2_v1_replay_audit as replay_audit
from linux_glob_v1_native_support import require,identity,sha,strict,save
import runtime_build_processes as processes
native=support.native
SCHEMA='heptakernel.linux-glob-native.v1'
BUILD_SCHEMA='heptakernel.linux-glob-native-build.v1'

def exports():return strict(author.ABI.read_bytes())['exports']

def source_paths():
    paths={Path(__file__).resolve(),Path(support.__file__).resolve(),Path(cases.__file__).resolve(),
           Path(author.__file__).resolve(),author.SOURCE,author.ABI,author.LOCK,
           *reference.source_paths(),*support.qualified_sources(),*native.disjoint.input_paths(),
           native.stack.POLICY,native.prelink.LOCK_PATH,native.prelink.SOURCE,
           ROOT/'tests/test_linux_glob_v1_native_cases.py',ROOT/'tests/test_linux_glob_v1_native_reference.py',
           ROOT/'.github/workflows/native-linux-glob-v1.yml',ROOT/'docs/native-linux-glob-v1-native-qualification.md'}
    checked,_=reference_check.reference_files()
    paths.update(ROOT/name for name in checked)
    paths.update(ROOT/row['local_path'] for row in author.PINS)
    paths.update(ROOT/name for name in strict(native.prelink.LOCK_PATH.read_bytes()).get('source_inputs',{}))
    return sorted(support.qualified.local_imports(paths))

def inputs():return {str(path.relative_to(ROOT)):identity(path) for path in source_paths()}

def artifacts(output):
    return {str(path.relative_to(output)):identity(path) for path in sorted(output.rglob('*'))
            if path.is_file() and path!=output/'report.json'}

def snapshot_sources(output,frozen):
    for name,row in frozen.items():
        raw=(ROOT/name).read_bytes();require(sha(raw)==row['sha256'],'Source changed before snapshot')
        path=output/'source-inputs'/name;path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(raw)

def verify_sources(output,frozen):
    require(frozen==inputs(),'Native source closure changed')
    for name,row in frozen.items():
        raw=(output/'source-inputs'/name).read_bytes()
        require(len(raw)==row['bytes'] and sha(raw)==row['sha256'] and raw==(ROOT/name).read_bytes(),
                'Complete saved source differs: '+name)

def build(output,core,compiler_dir):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    frozen=inputs();snapshot_sources(output,frozen)
    report=dict(schema=BUILD_SCHEMA,status='BUILDING',output=str(output),source_inputs=frozen,builds={},
                hia_compiler_processes=0,native_gate_calls=0,subject_calls=0,subject_library_loads=0,
                original_c_calls=0,guest_executions=0,default_runtime_adopted=False,full_linux_acceptance='HOLD')
    save(output/'report.json',report)
    try:
        save(output/'source-author.json',author.check())
        save(output/'host-reference-source-check.json',reference_check.check())
        for variant in author.VARIANTS:
            source=author.SOURCE
            if variant!='correct':source=output/(variant+'.hepta');source.write_bytes(author.generate(variant))
            item=native.build(output/variant,source,exports(),core,compiler_dir)
            require(item['status']=='COMPILED','Glob native compiler failed')
            report['builds'][variant]=identity(output/variant/'report.json')
            report['hia_compiler_processes']+=item['subject_compiler_invocations']+item['gate_compiler_invocations']
            report['native_gate_calls']+=1;save(output/'report.json',report)
        require(len(report['builds'])==4 and report['hia_compiler_processes']==12 and report['native_gate_calls']==4,
                'Complete correct/incorrect compiler inventory differs')
        verify_sources(output,frozen);report.update(status='COMPILED',output_files=artifacts(output))
        save(output/'report.json',report);verify_build(output/'report.json');return report
    except BaseException as error:
        report.update(status='FAIL',error=repr(error),traceback=traceback.format_exc())
        save(output/'report.json',report);raise

def verify_build(path):
    path=Path(path).resolve();report=strict(path.read_bytes());output=Path(report['output'])
    require(report['schema']==BUILD_SCHEMA and report['status']=='COMPILED' and path==output/'report.json',
            'Incomplete glob native build')
    verify_sources(output,report['source_inputs'])
    require(set(report['builds'])==set(author.VARIANTS) and len(report['builds'])==4,'Wrong compiled variant set')
    for variant,row in report['builds'].items():
        support.qualified.check_identity(row);item=strict(Path(row['path']).read_bytes())
        require(Path(item['source']['path']).read_bytes()==author.generate(variant) and item['exports']==exports(),
                'Compiled complete source or ABI differs')
        native.verify_build(item)
        require(item['subject_calls']==item['subject_library_loads']==item['guest_executions']==0,'Build executed subject code')
    require(report['hia_compiler_processes']==12 and report['native_gate_calls']==4,'Compiler/gate totals differ')
    require(report['subject_calls']==report['subject_library_loads']==report['original_c_calls']==report['guest_executions']==0 and
            report['default_runtime_adopted'] is False and report['full_linux_acceptance']=='HOLD','Build scope changed')
    require(report['output_files']==artifacts(output),'Build artifact inventory changed')
    return report

def runtime_identity():
    require(sys.platform=='linux' and platform.machine().lower() in ('x86_64','amd64'),'Linux x86-64 required')
    require(sys.byteorder=='little' and C.sizeof(C.c_ulong)==C.sizeof(C.c_void_p)==8 and C.sizeof(C.c_int)==4,
            'Little-endian LP64 transport required')
    return dict(python=identity(sys.executable),version=sys.version,platform=sys.platform,machine=platform.machine(),
                byteorder=sys.byteorder,pointer_bytes=C.sizeof(C.c_void_p),ulong_bytes=C.sizeof(C.c_ulong),int_bytes=C.sizeof(C.c_int))

def invoke(library,buffers,entry,side,index,events,counts):
    replay_audit.deny_subject_execution('native-entry')
    arguments=[] if side=='counter' else buffers.arguments()
    before=buffers.snapshots();binding=library.check()
    row=dict(geometry=buffers.geometry(),arguments=arguments,before=before,executable_before=binding)
    prefix=dict(index=index,side=side,entry=entry,arguments=arguments,executable=binding,
                before_sha256=[sha(bytes.fromhex(value)) for value in before])
    events.write(json.dumps(dict(prefix,phase='attempt'),sort_keys=True)+'\n');events.flush()
    counts[side+'_attempts']+=1
    value=library.functions[entry](*arguments)
    counts[side+'_returns']+=1
    row.update({'return':value},after=buffers.snapshots(),executable_after=library.check())
    events.write(json.dumps(dict(prefix,phase='return',return_code=value,
                                after_sha256=[sha(bytes.fromhex(value)) for value in row['after']]),sort_keys=True)+'\n')
    events.flush();return row

def verify_observation(row,plan,index,libraries,oracle,*,protected=False,memory_index=None):
    require(type(row['index']) is int and type(row['memory_index']) is int,'Exact observation indices required')
    require(row['index']==index and all(row[key]==value for key,value in plan.items()),'Changed exact glob case plan')
    case=plan['case'];expected=cases.expected(case);variant=plan['variant']
    require(row['library']==variant,'Wrong native variant selected')
    require(row['hia']['executable_before']==row['hia']['executable_after']==libraries[variant]['binding'],
            'Saved HIA sealed file/text changed')
    for side in ('reference','counter'):
        require(row[side]['executable_before']==row[side]['executable_after']==oracle['binding'],
                'Saved original-C sealed file/text changed')
    memory_index=index if memory_index is None else memory_index
    require(row['memory_index']==memory_index,'Persistent backing generation differs')
    wanted=expected['return_code'] if variant=='correct' else plan['wrong_return']
    hia_spans=support.verify_memory(row['hia'],case,memory_index,wanted,protected=protected)
    c_spans=support.verify_memory(row['reference'],case,memory_index,expected['return_code'],protected=protected)
    support.verify_memory(row['counter'],case,memory_index,expected['original_entries'],protected=protected,getter=True)
    require(row['counter']['geometry']==row['reference']['geometry'] and
            row['counter']['before']==row['reference']['after'],'Counter getter did not observe the same retained C allocations')
    require(all(end<=other or other_end<=start for start,end in hia_spans for other,other_end in c_spans),
            'HIA and original-C backing allocations overlap')
    if variant!='correct':require(wanted!=expected['return_code'],'Compiled incorrect source not distinguished')
    return expected

def run_part(output,build_path,reference_path,*,protected=False):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    frozen=inputs();snapshot_sources(output,frozen)
    report=dict(schema=SCHEMA+'.part',status='RUNNING',output=str(output),protected=protected,source_inputs=frozen,
                build_report=identity(build_path),reference_report=identity(reference_path),runtime=runtime_identity(),
                libraries={},calls=0,hia_attempts=0,hia_returns=0,reference_attempts=0,reference_returns=0,
                counter_attempts=0,counter_returns=0,original_glob_entries=0,new_hia_compilers=0,new_native_gate_calls=0,
                guest_executions=0,default_runtime_adopted=False,full_linux_acceptance='HOLD')
    save(output/'report.json',report);libraries={};oracle=None;opened=[];persistent={}
    try:
        built=verify_build(build_path);original=reference.verify(reference_path)
        variants=('correct',) if protected else author.VARIANTS
        for variant in variants:
            item=strict(Path(built['builds'][variant]['path']).read_bytes())
            library=support.SealedLibrary(item['library']['path'],item['exports'],hia=True)
            libraries[variant]=library;report['libraries'][variant]=library.receipt()
        oracle=support.SealedLibrary(original['library']['path'],support.c_signatures(),hia=False)
        report['reference_library']=oracle.receipt()
        plans=cases.protected_plan() if protected else cases.ordinary_plan()
        with (output/'events.jsonl').open('x') as events,lzma.open(output/'observations.jsonl.xz','wt',preset=1) as journal:
            for index,plan in enumerate(plans):
                case=plan['case'];group=plan['reuse']
                if group is not None and group in persistent:
                    hia_buffers,c_buffers,memory_index=persistent[group]
                    hia_buffers.update_case(case,plan['caller_updates']);c_buffers.update_case(case,plan['caller_updates'])
                else:
                    memory_index=index
                    hia_buffers=support.Buffers(case,index,protected=protected)
                    c_buffers=support.Buffers(case,index,protected=protected)
                    opened.extend((hia_buffers,c_buffers))
                    if group is not None:persistent[group]=(hia_buffers,c_buffers,index)
                row=dict(plan,index=index,memory_index=memory_index,library=plan['variant'])
                row['hia']=invoke(libraries[plan['variant']],hia_buffers,cases.EXPORT,'hia',index,events,report)
                row['reference']=invoke(oracle,c_buffers,support.REFERENCE,'reference',index,events,report)
                row['counter']=invoke(oracle,c_buffers,support.COUNTER,'counter',index,events,report)
                journal.write(json.dumps(row,sort_keys=True)+'\n');journal.flush()
                report['calls']+=1;report['original_glob_entries']+=row['counter']['return']
                verify_observation(row,plan,index,report['libraries'],report['reference_library'],
                                   protected=protected,memory_index=memory_index)
                if group is None:
                    for buffers in (hia_buffers,c_buffers):buffers.close();opened.remove(buffers)
                if index%100==0:save(output/'report.json',report)
        for library in libraries.values():library.check()
        oracle.check();verify_sources(output,frozen)
        report.update(status='PASS',subject_library_loads=len(libraries),reference_library_loads=1,
                      full_backing_allocations_retained=True,complete_loaded_text_checked=True,
                      native_access_order_observed=False,source_interpreter_calls=0,readonly_aliasing_qualified=False)
        report['output_files']=artifacts(output);save(output/'report.json',report)
        verify_part(output/'report.json');return report
    except BaseException as error:
        report.update(status='FAIL',error=repr(error),traceback=traceback.format_exc())
        save(output/'report.json',report);raise
    finally:
        for buffers in opened:buffers.close()
        for library in libraries.values():library.close()
        if oracle is not None:oracle.close()

def verify_events(events,row,side):
    entry={'hia':cases.EXPORT,'reference':support.REFERENCE,'counter':support.COUNTER}[side]
    observed=row[side]
    prefix=dict(index=row['index'],side=side,entry=entry,arguments=observed['arguments'],
                executable=observed['executable_before'],before_sha256=[sha(bytes.fromhex(raw)) for raw in observed['before']])
    require(strict(next(events))==dict(prefix,phase='attempt'),'Changed or missing FFI attempt event')
    expected=dict(prefix,phase='return',return_code=observed['return'],
                  after_sha256=[sha(bytes.fromhex(raw)) for raw in observed['after']])
    require(strict(next(events))==expected,'Changed or missing FFI return event')

def verify_part(path):
    path=Path(path).resolve();report=strict(path.read_bytes());output=Path(report['output'])
    require(report['schema']==SCHEMA+'.part' and report['status']=='PASS' and path==output/'report.json','Incomplete native part')
    verify_sources(output,report['source_inputs']);require(report['runtime']==runtime_identity(),'Execution runtime changed')
    for key in ('build_report','reference_report'):support.qualified.check_identity(report[key])
    built=verify_build(report['build_report']['path']);original=reference.verify(report['reference_report']['path'])
    protected=report['protected'];require(type(protected) is bool,'Explicit protected mode required')
    variants=('correct',) if protected else author.VARIANTS
    require(set(report['libraries'])==set(variants) and report['subject_library_loads']==len(variants) and
            report['reference_library_loads']==1,'Library load inventory differs')
    for variant in variants:
        item=strict(Path(built['builds'][variant]['path']).read_bytes())
        support.verify_library(report['libraries'][variant],item['library']['path'],item['exports'],hia=True)
    support.verify_library(report['reference_library'],original['library']['path'],support.c_signatures(),hia=False)
    require(report['output_files']==artifacts(output),'Native part artifact inventory changed')
    plans=cases.protected_plan() if protected else cases.ordinary_plan()
    counts=Counter();reuse={};candidates={}
    with lzma.open(output/'observations.jsonl.xz','rt') as stream,(output/'events.jsonl').open() as events:
        for index,plan in enumerate(plans):
            row=strict(next(stream));group=plan['reuse'];memory_index=reuse[group]['index'] if group in reuse else index
            expected=verify_observation(row,plan,index,report['libraries'],report['reference_library'],
                                        protected=protected,memory_index=memory_index)
            counts['calls']+=1;counts['original_glob_entries']+=row['counter']['return']
            counts['reference_refusals']+=row['counter']['return']==0
            counts['original_no_matches']+=row['counter']['return']==1 and row['reference']['return']==0
            counts['original_matches']+=row['counter']['return']==1 and row['reference']['return']==1
            counts['incorrect_calls']+=plan['variant']!='correct';counts['persistent_calls']+=group is not None
            counts['group/'+plan['group']]+=1
            for side in ('hia','reference','counter'):verify_events(events,row,side)
            if group is not None:
                current={side:support.stable_identity(row[side]['geometry']) for side in ('hia','reference','counter')}
                if group not in reuse:reuse[group]=dict(index=index,identity=current)
                else:require(current==reuse[group]['identity'],'Persistent native allocation identity changed')
            if not protected and plan['variant']=='correct':
                candidates.setdefault('first',(row,plan,index,memory_index))
                if row['case']['roots']['pattern']:candidates.setdefault('pattern',(row,plan,index,memory_index))
                if row['case']['roots']['string']:candidates.setdefault('string',(row,plan,index,memory_index))
                if row['case']['lengths']['pattern']>=1<<63:candidates.setdefault('shape',(row,plan,index,memory_index))
                if expected['return_code']==cases.BAD:candidates.setdefault('refusal',(row,plan,index,memory_index))
                if expected['return_code']==0:candidates.setdefault('no-match',(row,plan,index,memory_index))
        require(stream.read()=='' and events.read()=='','Trailing or missing native observations')
    require(report['calls']==counts['calls'] and report['original_glob_entries']==counts['original_glob_entries'],
            'Actual original entry totals differ')
    for side in ('hia','reference','counter'):
        require(report[side+'_attempts']==report[side+'_returns']==counts['calls'],'FFI attempt/return totals differ')
    require(report['full_backing_allocations_retained'] is True and report['complete_loaded_text_checked'] is True,
            'Incomplete memory/text observation')
    require(report['native_access_order_observed'] is False and report['readonly_aliasing_qualified'] is False,
            'Unqualified native access/alias claim')
    require(report['new_hia_compilers']==report['new_native_gate_calls']==report['source_interpreter_calls']==report['guest_executions']==0 and
            report['default_runtime_adopted'] is False and report['full_linux_acceptance']=='HOLD','Native scope changed')
    controls=[] if protected else saved_controls(candidates,report)
    return dict(status='PASS',counts=dict(counts),persistent_sequences=len(reuse),saved_observation_controls=controls,
                new_native_calls=0,new_reference_wrapper_calls=0,new_reference_getter_calls=0,new_original_glob_entries=0,
                new_compilers=0,new_library_loads=0,new_guests=0)

def saved_controls(candidates,report):
    require(set(candidates)=={'first','pattern','string','shape','refusal','no-match'},'Missing replay-control witnesses')
    definitions=(('hia-return','first'),('reference-return','first'),('pattern-byte','pattern'),
                 ('string-byte','string'),('enclosing-guard','first'),('entry-on-refusal','refusal'),
                 ('missing-entry-on-no-match','no-match'),('full-u64-metadata','shape'),
                 ('logical-view-length','first'),('sealed-text','first'))
    observed=[]
    for name,key in definitions:
        original,plan,index,memory_index=candidates[key];row=strict(json.dumps(original))
        if name=='hia-return':row['hia']['return']^=1
        elif name=='reference-return':row['reference']['return']^=1
        elif name in ('pattern-byte','string-byte'):
            position=0 if name=='pattern-byte' else 1
            raw=bytearray.fromhex(row['hia']['after'][position])
            raw[row['hia']['geometry']['allocations'][position]['offset']]^=1
            row['hia']['after'][position]=raw.hex()
        elif name=='enclosing-guard':
            raw=bytearray.fromhex(row['reference']['after'][0]);raw[-1]^=1
            row['reference']['after'][0]=raw.hex()
        elif name=='entry-on-refusal':row['counter']['return']=1
        elif name=='missing-entry-on-no-match':row['counter']['return']=0
        elif name=='full-u64-metadata':row['hia']['arguments'][1]&=(1<<32)-1
        elif name=='logical-view-length':row['hia']['geometry']['views'][0]['length']+=1
        else:row['reference']['executable_after']['text_sha256']='0'*64
        require(row!=original,'Replay control did not change the observation')
        try:
            verify_observation(row,plan,index,report['libraries'],report['reference_library'],memory_index=memory_index)
        except (ValueError,AssertionError,KeyError,IndexError):observed.append(name)
        else:raise ValueError('Changed saved observation admitted: '+name)
    return observed

def protected_process(output,build_path,reference_path):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    argv=[str(Path(sys.executable).resolve()),'-I','-S','-B',str(Path(__file__).resolve()),
          '--protected',str(Path(build_path).resolve()),'--reference-report',str(Path(reference_path).resolve()),
          '--output',str(output/'observed')]
    process=None;failure=None;stopped=False
    try:
        with (output/'stdout').open('xb') as stdout,(output/'stderr').open('xb') as stderr:
            process=subprocess.Popen(argv,stdout=stdout,stderr=stderr,start_new_session=True)
            processes.wait_without_reaping(process,300)
    except BaseException as error:failure=error
    finally:
        stopped=processes.stop_process_group(process)
        row=dict(argv=argv,timeout_seconds=300,exit=None if process is None else process.returncode,
                 process_group_stopped=stopped,error=None if failure is None else repr(failure),
                 stdout=identity(output/'stdout'),stderr=identity(output/'stderr'),report_path=str(output/'observed/report.json'))
        save(output/'process.json',row)
    if failure is not None:raise failure
    require(row['exit']==0 and stopped and not (output/'stderr').read_bytes(),'Protected native child failed')
    verify_part(output/'observed/report.json');return row

def campaign(output,build_path):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='RUNNING',output=str(output),build_report=identity(build_path),
                new_hia_compilers=0,new_native_gate_calls=0,guest_executions=0,
                default_runtime_adopted=False,full_linux_acceptance='HOLD')
    save(output/'report.json',report)
    try:
        verify_build(build_path);original=reference.build(output/'linux-reference')
        report['reference_report']=identity(output/'linux-reference/report.json')
        ordinary=run_part(output/'ordinary',build_path,report['reference_report']['path'])
        report['ordinary_report']=identity(output/'ordinary/report.json')
        child=protected_process(output/'protected',build_path,report['reference_report']['path'])
        report['protected_process']=identity(output/'protected/process.json')
        report['protected_report']=identity(child['report_path'])
        guarded=strict(Path(child['report_path']).read_bytes());parts=(ordinary,guarded)
        report.update(status='PASS',native_calls=sum(part['calls'] for part in parts),
                      native_attempts=sum(part['hia_attempts'] for part in parts),native_returns=sum(part['hia_returns'] for part in parts),
                      reference_wrapper_calls=sum(part['reference_returns'] for part in parts),
                      reference_getter_calls=sum(part['counter_returns'] for part in parts),
                      original_glob_entries=sum(part['original_glob_entries'] for part in parts),
                      original_c_compilations=original['original_c_compilations'],
                      subject_library_loads=sum(part['subject_library_loads'] for part in parts),
                      reference_library_loads=sum(part['reference_library_loads'] for part in parts),
                      protected_native_calls=guarded['calls'],output_files=artifacts(output))
        save(output/'report.json',report);verify_report(output/'report.json');return report
    except BaseException as error:
        report.update(status='FAIL',error=repr(error),traceback=traceback.format_exc())
        save(output/'report.json',report);raise

def verify_report(path):
    path=Path(path).resolve();report=strict(path.read_bytes());output=Path(report['output'])
    require(report['schema']==SCHEMA and report['status']=='PASS' and path==output/'report.json','Incomplete glob qualification')
    for key in ('build_report','reference_report','ordinary_report','protected_report','protected_process'):
        support.qualified.check_identity(report[key])
    require(report['output_files']==artifacts(output),'Complete campaign artifacts changed')
    built=verify_build(report['build_report']['path']);original=reference.verify(report['reference_report']['path'])
    parts=[strict(Path(report[key]['path']).read_bytes()) for key in ('ordinary_report','protected_report')]
    verified=[verify_part(report[key]['path']) for key in ('ordinary_report','protected_report')]
    require(parts[0]['protected'] is False and parts[1]['protected'] is True,'Protected mode differs')
    for part in parts:
        require(part['build_report']==report['build_report'] and part['reference_report']==report['reference_report'],
                'Native part substituted another build/reference')
    for key,relative in (('ordinary_report','ordinary/report.json'),('protected_report','protected/observed/report.json'),
                         ('protected_process','protected/process.json'),('reference_report','linux-reference/report.json')):
        require(Path(report[key]['path'])==output/relative,'Campaign-local report path differs')
    child=strict(Path(report['protected_process']['path']).read_bytes())
    require(child['exit']==0 and child['error'] is None and child['process_group_stopped'] is True and
            child['timeout_seconds']==300 and child['report_path']==report['protected_report']['path'],'Protected process did not pass')
    for key in ('stdout','stderr'):support.qualified.check_identity(child[key])
    require(not Path(child['stderr']['path']).read_bytes(),'Protected process diagnostics')
    expected_argv=[str(Path(sys.executable).resolve()),'-I','-S','-B',str(Path(__file__).resolve()),
                   '--protected',report['build_report']['path'],'--reference-report',report['reference_report']['path'],
                   '--output',parts[1]['output']]
    require(child['argv']==expected_argv,'Wrong protected process command')
    count=sum(part['calls'] for part in parts);entered=sum(part['original_glob_entries'] for part in parts)
    require(report['native_calls']==report['native_attempts']==report['native_returns']==report['reference_wrapper_calls']==
            report['reference_getter_calls']==count and report['original_glob_entries']==entered,'Campaign call totals differ')
    require(report['original_c_compilations']==original['original_c_compilations']==2 and
            report['protected_native_calls']==parts[1]['calls'] and report['subject_library_loads']==5 and
            report['reference_library_loads']==2,'Campaign build/load/protected totals differ')
    require(report['new_hia_compilers']==report['new_native_gate_calls']==report['guest_executions']==0 and
            report['default_runtime_adopted'] is False and report['full_linux_acceptance']=='HOLD','Campaign scope changed')
    return dict(schema=SCHEMA+'.replay',status='PASS',original_report=identity(path),replayed_native_calls=count,
                replayed_reference_wrapper_calls=count,replayed_reference_getter_calls=count,replayed_original_glob_entries=entered,
                parts=verified,hia_build_processes=built['hia_compiler_processes'],new_native_calls=0,
                new_reference_wrapper_calls=0,new_reference_getter_calls=0,new_original_glob_entries=0,
                new_compilers=0,new_library_loads=0,new_guests=0,full_linux_acceptance='HOLD')

def saved_replay(output,path):
    output=Path(output).resolve();require(not output.exists(),'Fresh replay output required');output.mkdir(parents=True)
    result=dict(schema=SCHEMA+'.replay',status='RUNNING',original_report=identity(path));save(output/'report.json',result)
    audit=None
    try:
        campaign_report=strict(Path(path).read_bytes());support.qualified.check_identity(campaign_report['build_report'])
        built=strict(Path(campaign_report['build_report']['path']).read_bytes());libraries={}
        for variant,row in built['builds'].items():
            support.qualified.check_identity(row);libraries[variant]=strict(Path(row['path']).read_bytes())['library']['path']
        require(set(libraries)==set(author.VARIANTS) and len(libraries)==4,'Incomplete replay static decoder inventory')
        audit=replay_audit.ReplayAudit(libraries,native.trusted_decoder(),native.stack.decode,event_path=output/'execution-audit.jsonl')
        with audit:result=verify_report(path)
        receipt=audit.receipt()
        require(receipt['static_decoder_subprocess_attempts']==12 and receipt['rejected_attempts']==0 and
                receipt['scope_completed'] is True and receipt['active'] is False,'Saved replay execution boundary differs')
        result['execution_audit']=receipt;result['execution_audit_journal']=identity(output/'execution-audit.jsonl')
        save(output/'report.json',result);return result
    except BaseException as error:
        result.update(status='FAIL',error=repr(error),traceback=traceback.format_exc())
        if audit is not None:result['execution_audit']=audit.receipt()
        save(output/'report.json',result);raise

def main():
    parser=argparse.ArgumentParser(description=__doc__);mode=parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--build',action='store_true');mode.add_argument('--run',type=Path)
    mode.add_argument('--replay',type=Path);mode.add_argument('--protected',type=Path)
    parser.add_argument('--output',type=Path,required=True);parser.add_argument('--core-compiler',type=Path)
    parser.add_argument('--disjoint-compiler-dir',type=Path);parser.add_argument('--reference-report',type=Path)
    args=parser.parse_args()
    if args.build:
        require(args.core_compiler and args.disjoint_compiler_dir,'Pinned compiler paths required')
        result=build(args.output,args.core_compiler,args.disjoint_compiler_dir)
    elif args.run:result=campaign(args.output,args.run)
    elif args.protected:
        require(args.reference_report,'Protected worker needs the qualified C reference')
        result=run_part(args.output,args.protected,args.reference_report,protected=True)
    else:result=saved_replay(args.output,args.replay)
    print(json.dumps({key:result[key] for key in ('schema','status','native_calls','calls','replayed_native_calls','original_glob_entries') if key in result},sort_keys=True))

if __name__=='__main__':main()
