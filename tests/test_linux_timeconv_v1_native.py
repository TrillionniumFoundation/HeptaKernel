#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Timeconv native differential acquisition and audited saved-file review."""
from __future__ import annotations
import argparse
import copy
import ctypes as C
import gzip
import io
import json
import os
from pathlib import Path
import platform
import signal
import subprocess
import sys
import time
import traceback
from collections import Counter
if not __debug__ or sys.flags.optimize:
    raise SystemExit("Timeconv qualification requires assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import author_linux_timeconv_v1 as author
import hia_primitives_native as native
import linux_timeconv_v1_cases as catalog
import linux_timeconv_v1_native_reference as reference
import linux_timeconv_v1_native_adapter as adapter
import linux_ucs2_v1_native_support as transport
import linux_ucs2_v1_replay_audit as audit
import runtime_build_processes as processes
identity,save,strict=transport.identity,transport.save,transport.strict
require,sha=transport.require,transport.sha
SCHEMA='heptakernel.linux-timeconv-native.v1'
BUILD_SCHEMA=SCHEMA+'.build'
EXPORTS={row['name']:{'parameters':row['parameter_codes'],'effects':row['effect_mask']}
         for row in author.abi()['exports']}
QUALIFIED_SUPPORT={
 'tests/linux_ucs2_v1_native_support.py':(16440,'bd02b751f6378379246545e6675d5fa88f8d8dcb341ec72fd8a8c9f02704f2c3'),
 'tests/linux_ucs2_v1_replay_audit.py':(9850,'e9fa76d264d670dc12acb219aa12f16d45e6ffa86beab62a2cecfb64160eac3c')}
SIGNALS=(signal.SIGINT,signal.SIGTERM)
SOURCE_SHA='122986db3adb31c15e7b14cc464e6c5e451e26386f28d4e5181f3e9279cda9be'

def exact(left,right): return adapter.same(left,right)

def check_author():
    text=author.source(); raw=(ROOT/author.SOURCE).read_bytes()
    require(raw==text.encode() and len(raw)==16878 and sha(raw)==SOURCE_SHA,'Published HIA source changed')
    require(exact(strict((ROOT/author.ABI).read_bytes()),author.abi()),'Published logical/physical ABI changed')
    return {'stage':'source-byte-check-only','source':identity(ROOT/author.SOURCE),
            'abi':identity(ROOT/author.ABI),'new_VM_calls':0,'new_compilers':0,'new_targets':0}

def source_paths():
    for name,(size,digest) in QUALIFIED_SUPPORT.items():
        raw=(ROOT/name).read_bytes()
        require(len(raw)==size and sha(raw)==digest,'Qualified transport/audit helper changed')
    paths=set(reference.source_paths())|{
        Path(__file__).resolve(),Path(adapter.__file__).resolve(),Path(author.__file__).resolve(),
        Path(catalog.__file__).resolve(),ROOT/author.SOURCE,ROOT/author.ABI,
        ROOT/(author.SOURCE+'.LICENSE'),ROOT/'tests/test_linux_timeconv_v1_cases.py',
        ROOT/'tests/test_linux_timeconv_v1_native_contract.py',
        ROOT/'docs/native-linux-timeconv-v1.md',ROOT/'docs/native-linux-timeconv-v1-source-arithmetic.md',
        ROOT/'tests/linux_timeconv_v1_text.py',ROOT/'docs/native-linux-timeconv-v1-qualification.md',
        ROOT/'.github/workflows/native-linux-timeconv-v1.yml',
        ROOT/'compatibility/hia-toolchain-lock.json',native.prelink.LOCK_PATH,
        ROOT/'compatibility/hia-link-disjoint-toolchain-lock.json',*native.disjoint.input_paths(),
        native.stack.POLICY,native.prelink.SOURCE}
    lock=strict(native.prelink.LOCK_PATH.read_bytes())
    paths.update(ROOT/name for name in lock.get('source_inputs',{}))
    closed=sorted(transport.local_imports(paths))
    require(all(p.is_file() and p.resolve().is_relative_to(ROOT) for p in closed),'Incomplete local input closure')
    return closed

def inputs():
    return {str(p.relative_to(ROOT)):{**identity(p),'mode':p.stat().st_mode&0o777} for p in source_paths()}

def artifacts(output):
    return {str(p.relative_to(output)):{**identity(p),'mode':p.stat().st_mode&0o777}
            for p in sorted(output.rglob('*')) if p.is_file() and p!=output/'report.json'}

def snapshot(output,frozen):
    for name,row in frozen.items():
        p=output/'source-inputs'/name; p.parent.mkdir(parents=True,exist_ok=True)
        raw=(ROOT/name).read_bytes()
        require(len(raw)==row['bytes'] and sha(raw)==row['sha256'],'Input changed before snapshot')
        p.write_bytes(raw); p.chmod(row['mode'])

def verify_sources(output,frozen):
    require(exact(frozen,inputs()),'Complete source input closure changed')
    for name,row in frozen.items():
        p=output/'source-inputs'/name
        require(p.read_bytes()==(ROOT/name).read_bytes() and
                p.stat().st_mode&0o777==row['mode'],'Snapshot bytes/mode changed: '+name)

def variant_sources():
    source = author.source(); rows = list(catalog.variants(source))
    require(len({name for name, _, _ in rows}) == len(rows) and all(name != "correct" for name, _, _ in rows),
            "Duplicate or reserved incorrect source identity")
    return {"correct": source, **{name: text for name, text, _ in rows}}


def public_abi(exports=None):
    exports=EXPORTS if exports is None else exports
    path=ROOT/"compatibility/hia-link-disjoint-toolchain-lock.json";lock=strict(path.read_bytes())
    require(lock["public_parameters"]=="0..6 scalar/readbuf/mutbuf values; each scalar consumes one register word and each view two; total at most six",
            "Original public ABI contract changed")
    checked={}
    for name,spec in exports.items():
        parameters=spec["parameters"];widths=[2 if kind in (6,7) else 1 for kind in parameters]
        require(len(parameters)<=6 and sum(widths)<=6,"Export exceeds original six-word public ABI: "+name)
        checked[name]=dict(parameters=parameters,physical_widths=widths,physical_words=sum(widths))
    return dict(lock=identity(path),maximum_public_words=6,exports=checked)


class CompilerAttempts:
    def __init__(self,output,core,directory):
        self.path=output/"compiler-attempts.jsonl";self.stream=self.path.open("x")
        self.compilers={str(Path(core).resolve()):"gate",str(Path(directory).resolve()/"compiler-rebuilt-2"):"subject"}
        self.active=False;self.completed=False;self.variant=None;self.count=0

    def __enter__(self):
        self.active=True;sys.addaudithook(self.observe);return self

    def observe(self,name,args):
        if not self.active or name!="subprocess.Popen":return
        executable,argv,_,_=args
        if executable not in self.compilers:return
        row=dict(index=self.count,variant=self.variant,kind=self.compilers[executable],argv=list(argv))
        self.stream.write(json.dumps(row,sort_keys=True)+"\n");self.stream.flush();self.count+=1

    def __exit__(self,kind,value,tb):
        self.active=False;self.completed=kind is None;self.stream.close()

    def receipt(self):
        return dict(attempted_compiler_processes=self.count,scope_completed=self.completed,active=self.active,
                    journal=identity(self.path),observation="subprocess.Popen audit events for the two original qualified compiler paths")


def build(output, core, compiler_dir):
    audit.deny_subject_execution('timeconv-HIA-build')
    output = Path(output).resolve(); output.mkdir(parents=True, exist_ok=False)
    frozen = inputs(); snapshot(output, frozen)
    report = dict(schema=BUILD_SCHEMA, status="BUILDING", output=str(output), source_inputs=frozen,
                  builds={}, hia_compiler_processes=0, native_prelink_calls=0,
                  attempted_compiler_processes=0,
                  hia_compiler_processes_scope="Successfully completed modules only; attempted processes are recorded separately",
                  subject_calls=0, guest_executions=0, full_linux_acceptance="HOLD")
    save(output / "report.json", report);observer=None
    try:
        report["public_abi"]=public_abi();save(output/"report.json",report)
        save(output / "source-check.json", check_author())
        observer=CompilerAttempts(output,core,compiler_dir)
        with observer:
            for name, text in variant_sources().items():
                observer.variant=name;path = (ROOT/author.SOURCE)
                if name != "correct":
                    path = output / (name + ".hepta"); path.write_text(text)
                built = native.build(output / name, path, EXPORTS, core, compiler_dir)
                report["builds"][name] = identity(output / name / "report.json")
                report["hia_compiler_processes"] += built["subject_compiler_invocations"] + built["gate_compiler_invocations"]
                report["native_prelink_calls"] += 1
                save(output / "report.json", report)
        report["compiler_attempts"]=observer.receipt()
        report["attempted_compiler_processes"]=observer.count
        verify_sources(output, frozen)
        report.update(status="COMPILED", output_files=artifacts(output))
        save(output / "report.json", report); verify_build(output / "report.json")
    except BaseException as error:
        report.update(status="FAIL", error=repr(error)); raise
    finally:
        if observer is not None:
            report["compiler_attempts"]=observer.receipt();report["attempted_compiler_processes"]=observer.count
        save(output / "report.json", report)
    return report


def verify_build(path):
    path = Path(path).resolve(); report = strict(path.read_bytes()); output = Path(report["output"])
    require(path == output / "report.json" and report["schema"] == BUILD_SCHEMA and
            report["status"] == "COMPILED", "Incomplete timeconv build")
    verify_sources(output, report["source_inputs"])
    require(report["public_abi"]==public_abi(),"Public ABI validation differs")
    variants = variant_sources()
    require(set(report["builds"]) == set(variants) and len(variants) == len(list(catalog.variants(author.source()))) + 1, "Wrong variant inventory")
    for name, row in report["builds"].items():
        transport.check_identity(row); built = strict(Path(row["path"]).read_bytes())
        require(Path(built["source"]["path"]).read_text() == variants[name], "Wrong compiled source")
        require(built["exports"] == EXPORTS, "Wrong exported timeconv ABI")
        native.verify_build(built)
        require(built["subject_calls"] == built["subject_library_loads"] == built["guest_executions"] == 0,
                "Build executed subject code")
    require(report["hia_compiler_processes"] == 3 * len(variants) and report["native_prelink_calls"] == len(variants),
            "Wrong build process counts")
    require(report["hia_compiler_processes_scope"]=="Successfully completed modules only; attempted processes are recorded separately",
            "Compiler completion count scope changed")
    attempts=report["compiler_attempts"];transport.check_identity(attempts["journal"])
    require(report["attempted_compiler_processes"]==attempts["attempted_compiler_processes"]==3*len(variants) and attempts["scope_completed"] is True and attempts["active"] is False and
            Path(attempts["journal"]["path"])==output/"compiler-attempts.jsonl" and
            attempts["observation"]=="subprocess.Popen audit events for the two original qualified compiler paths",
            "Incomplete compiler attempt observations")
    rows=[strict(line) for line in Path(attempts["journal"]["path"]).read_text().splitlines()];expected=[]
    for name in variants:
        graph=strict(Path(report["builds"][name]["path"]).read_bytes())
        for kind,tool in (("subject","compiler"),("subject","compiler"),("gate","core")):
            expected.append(dict(index=len(expected),variant=name,kind=kind,argv=[graph[tool]["path"]]))
    require(rows==expected,"Original compiler attempt order/arguments differ")
    require(type(report["subject_calls"]) is int and type(report["guest_executions"]) is int and
            report["subject_calls"] == report["guest_executions"] == 0 and
            report["full_linux_acceptance"] == "HOLD", "Changed build scope")
    require(report["output_files"] == artifacts(output), "Build artifacts changed")
    return report


def runtime_identity():
    require(sys.platform=='linux' and platform.machine().lower() in ('x86_64','amd64'),'Linux x86-64 required')
    require(sys.byteorder=='little' and all(C.sizeof(t)==8 for t in
            (C.c_void_p,C.c_size_t,C.c_ulong,C.c_ulonglong,C.c_longlong,C.c_uint64)) and
            C.sizeof(C.c_uint)==C.sizeof(C.c_int)==4,'Exact little-endian GNU LP64 original types required')
    return dict(python=identity(sys.executable),version=sys.version,platform=sys.platform,
        machine=platform.machine(),byteorder=sys.byteorder,pointer_bytes=8,size_t_bytes=8,
        ulong_bytes=8,ulonglong_bytes=8,longlong_bytes=8,uint_bytes=4,int_bytes=4)


def event(stream, row):
    stream.write(json.dumps(row, sort_keys=True) + "\n"); stream.flush()


def expected_library(path):
    raw = Path(path).read_bytes(); text = native.elf(raw)["sections"][".text"]["data"]
    return dict(file_bytes=len(raw), file_sha256=sha(raw), text_bytes=len(text),
                text_sha256=sha(text), seals=sum(getattr(transport.fcntl, name) for name in transport.SEAL_NAMES))


def verify_library(receipt, path, exports, *, hia):
    require(set(receipt) == {"file", "sealed_path", "text_base", "binding", "exports"}, "Wrong sealed library receipt")
    require(receipt["file"] == identity(path) and receipt["exports"] == list(exports), "Sealed file/export identity differs")
    raw = Path(path).read_bytes()
    if hia: native.hia_ordinary_elf.validate(raw, native.elf(raw), list(exports))
    else: native.inspect_oracle_library(path, exports)
    require(receipt["binding"] == expected_library(path), "Complete sealed file/text binding differs")
    require(type(receipt["text_base"]) is int and 0 < receipt["text_base"] < 1 << 64, "Invalid loaded text address")
    require(type(receipt["sealed_path"]) is str and receipt["sealed_path"].startswith("/proc/self/fd/") and
            receipt["sealed_path"].rsplit("/", 1)[1].isdigit(), "Missing sealed loader path")

def invoke(index,side,library,buffers,case,events,counts,*,called=True):
    audit.deny_subject_execution('timeconv-'+side+'-entry')
    op=case['operation']; declared=adapter.signature(side,op)
    argv=buffers.arguments(called=called); before=buffers.memory(); binding=library.check(); value=None
    if called:
        function=library.functions[declared['entry']]; adapter.verify_function(function,side,op)
        event(events,dict(index=index,side=side,entry=declared['entry'],signature=declared,event='attempt',argv=argv))
        counts[side+'_attempts']+=1
        value=function(*argv)
        counts[side+'_returns']+=1
        event(events,dict(index=index,side=side,entry=declared['entry'],signature=declared,event='return',value=value))
        adapter.typed_return(side,op,value)
    return dict(called=called,entry=declared['entry'],signature=declared,argv=argv,before=before,
                after=buffers.memory(),value=value,library_before=binding,library_after=library.check())

def exact_json(value): return json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False)

def expected_events(row,side):
    observed=row[side]
    if observed is None or not observed['called']: return []
    return [dict(index=row['index'],side=side,entry=observed['entry'],signature=observed['signature'],
                 event='attempt',argv=observed['argv']),
            dict(index=row['index'],side=side,entry=observed['entry'],signature=observed['signature'],
                 event='return',value=observed['value'])]

def verify_events(stream,row,side):
    for expected in expected_events(row,side):
        try: observed=strict(next(stream))
        except StopIteration as error: raise ValueError('Missing actual FFI event') from error
        require(exact(observed,expected),'Actual typed FFI event changed')

COUNT_KEYS=('hia_calls','original_c_calls','c_void_calls','c_skipped_calls',
 'correct_refusals','raw_no_access_calls','protected_calls','retained_calls','retained_transitions',
 'caller_update_segments','caller_update_bytes','wrong_variant_calls',
 'hia_wide_signed_year_calls','c_wide_signed_year_calls',
 'c_negative_seconds_calls','c_negative_offset_calls','hia_nonzero_offset_high32_calls',
 'c_aligned_projection_calls','hia_all_active_ends_at_guard_calls','c_all_active_ends_at_guard_calls')
TOTAL_KEYS=(*COUNT_KEYS,'hia_attempts','hia_returns','original_c_attempts','original_c_returns',
            'subject_library_loads','original_c_library_loads')

def observation_counts(row,checked,prior=None):
    spec=row['spec']; case=spec['case']; raw=spec['group']=='raw-pointer'
    c=row['original_c']; called=c is not None and c['called']; h=row['hia']; correct=checked['correct']
    counts=Counter({key:0 for key in COUNT_KEYS})
    counts.update(hia_calls=1,original_c_calls=int(called),c_void_calls=int(called),
        c_skipped_calls=int(not called),
        correct_refusals=int(spec['variant']=='correct' and not correct['admitted']),
        raw_no_access_calls=int(raw),protected_calls=int(spec['group'] in ('protected','raw-pointer')),
        retained_calls=int(spec['group']=='persistent'),wrong_variant_calls=int(spec['variant']!='correct'),
        hia_nonzero_offset_high32_calls=int(case['raw_offset']>>32!=0))
    if not raw and checked['wanted']['admitted']:
        value=int.from_bytes(bytes.fromhex(adapter.fields_from_memory(h['after'],case)['tm_year']),
                             'little',signed=True)
        counts['hia_wide_signed_year_calls']=int(not -(1<<31)<=value<(1<<31))
    if called:
        require(c['value'] is None,'Original C did not retain true void')
        value=int.from_bytes(bytes.fromhex(adapter.fields_from_memory(c['after'],case)['tm_year']),
                             'little',signed=True)
        counts['c_wide_signed_year_calls']=int(not -(1<<31)<=value<(1<<31))
        counts['c_negative_seconds_calls']=int(c['argv'][0]<0)
        counts['c_negative_offset_calls']=int(c['argv'][1]<0)
        counts['c_aligned_projection_calls']=int(c['before']['roots'][0]['logical_offset']!=0)
    if prior is not None:
        adapter.verify_retained_transition(prior,row); counts['retained_transitions']=1
        counts['caller_update_segments']=len(case['caller_updates'])
        counts['caller_update_bytes']=sum(len(bytes.fromhex(x['bytes_hex'])) for x in case['caller_updates'])
    if spec['group']=='protected' and correct['admitted']:
        for side in ('hia','original_c'):
            observed=row[side]
            if not observed['called']: continue
            view=case['views'][0]; owner=observed['before']['roots'][0]
            # Count the actual final writable field boundary (40 bytes), not unused view tail.
            at_guard=(owner['logical_offset']+view['offset']+40==owner['description']['length'])
            counts[('hia' if side=='hia' else 'c')+'_all_active_ends_at_guard_calls']=int(at_guard)
    return counts

def planned():
    source=author.source(); groups={}; operations={name:{'hia':0,'original_c':0} for name in catalog.EXPORTS}
    for protected in (False,True):
        for spec in adapter.plan(source,protected):
            correct,_,c=adapter.outcomes(spec); called=c is not None and c['original_c_admitted']
            group=groups.setdefault(spec['group'],{'hia':0,'original_c':0})
            group['hia']+=1; group['original_c']+=int(called)
            operations[spec['case']['operation']]['hia']+=1
            operations[spec['case']['operation']]['original_c']+=int(called)
    return {'scope':'planned_only_no_execution','groups':groups,'operations':operations,
            'hia':sum(x['hia'] for x in groups.values()),'original_c':sum(x['original_c'] for x in groups.values()),
            'modules':len(variant_sources()),'exports_per_module':len(EXPORTS),
            'new_hia_calls':0,'new_C_calls':0,'new_compilers':0}

class LoadAttempts:
    def __init__(self,path):
        self.path=path; self.stream=path.open('x'); self.active=False; self.completed=False; self.rows=[]
    def __enter__(self):
        self.active=True; sys.addaudithook(self.observe); return self
    def observe(self,name,args):
        if self.active and name=='ctypes.dlopen':
            row={'index':len(self.rows),'event':name,'path':args[0]}
            event(self.stream,row); self.rows.append(row)
    def __exit__(self,kind,value,tb):
        self.active=False; self.completed=kind is None; self.stream.close()
    def receipt(self):
        return {'attempts':len(self.rows),'scope_completed':self.completed,'active':self.active,
                'journal':identity(self.path),'observation':'actual ctypes.dlopen audit attempts; success requires sealed receipts'}

def run_part(output,build_path,reference_path,*,protected=False):
    audit.deny_subject_execution('timeconv-native-part')
    built=verify_build(build_path); ref=reference.verify(reference_path)
    output=Path(output).resolve(); output.mkdir(parents=True,exist_ok=False)
    frozen=inputs(); snapshot(output,frozen)
    report=dict(schema=SCHEMA+'.part',status='RUNNING',output=str(output),protected=protected,
        build_report=identity(build_path),reference_report=identity(reference_path),source_inputs=frozen,
        runtime=runtime_identity(),hia_attempts=0,hia_returns=0,original_c_attempts=0,original_c_returns=0,
        hia_by_operation={name:0 for name in catalog.EXPORTS},c_by_operation={name:0 for name in catalog.EXPORTS},
        libraries={},subject_library_loads=0,original_c_library_loads=0,new_hia_compilers=0,new_native_gate_calls=0,
        guest_executions=0,default_runtime_adopted=False,full_linux_acceptance='HOLD')
    report.update({key:0 for key in COUNT_KEYS}); save(output/'report.json',report)
    loaded={}; retained=None; prior=None; failure=None; load_observer=LoadAttempts(output/'load-attempts.jsonl')
    try:
        variants=('correct',) if protected else tuple(variant_sources())
        with load_observer:
            for variant in variants:
                graph=strict(Path(built['builds'][variant]['path']).read_bytes())
                loaded[variant]=transport.SealedLibrary(graph['library']['path'],EXPORTS,hia=True)
                report['subject_library_loads']+=1
                report['libraries'][variant]=loaded[variant].receipt(); save(output/'report.json',report)
            loaded['original_c']=transport.SealedLibrary(ref['library']['path'],adapter.c_exports(),hia=False)
            report['original_c_library_loads']+=1; report['libraries']['original_c']=loaded['original_c'].receipt()
        report['load_attempts']=load_observer.receipt(); save(output/'report.json',report)
        bindings={name:library.check() for name,library in loaded.items()}
        with gzip.open(output/'observations.jsonl.gz','xt') as journal,(output/'events.jsonl').open('x') as events:
            for index,spec in enumerate(adapter.plan(author.source(),protected)):
                case=spec['case']; raw=spec['group']=='raw-pointer'; persistent=spec['group']=='persistent'
                owned=[]
                try:
                    if persistent:
                        if retained is None:
                            require(case['retained_step']==0 and not case['caller_updates'],'Initial retained allocation has pending caller edits')
                            retained=[]
                            retained.append(adapter.Buffers(spec,index))
                            retained.append(adapter.Buffers(spec,index,c_reference=True))
                        else:
                            for buffer in retained: buffer.apply_updates(spec)
                        owned=retained
                        require(owned[0].logical_roots()==case['roots_hex'],'Actual retained HIA before-state differs')
                    else:
                        owned.append(adapter.Buffers(spec,index,protected=protected))
                        if not raw: owned.append(adapter.Buffers(spec,index,c_reference=True,protected=protected))
                    c_before=None if raw else owned[1].logical_roots()
                    correct,wanted,c_expected=adapter.outcomes(spec,c_before)
                    hia=invoke(index,'hia',loaded[spec['variant']],owned[0],case,events,report)
                    original_c=None if raw else invoke(index,'original_c',loaded['original_c'],owned[1],case,events,report,
                                                       called=c_expected['original_c_admitted'])
                    row=dict(index=index,spec=spec,c_before_roots_hex=c_before,
                             hia=hia,original_c=original_c)
                    journal.write(exact_json(row)+'\n'); journal.flush()
                    checked=adapter.verify_row(row,spec,index,bindings,c_before,
                                protected=protected,allocation_index=owned[0].index)
                    report.update({key:report[key]+value for key,value in observation_counts(row,checked,prior if persistent else None).items()})
                    report['hia_by_operation'][case['operation']]+=1
                    report['c_by_operation'][case['operation']]+=int(original_c is not None and original_c['called'])
                    if persistent: prior=row
                    if index%128==0: save(output/'report.json',report)
                finally:
                    if owned is not retained:
                        errors=[]
                        for buffer in owned:
                            try: buffer.close()
                            except BaseException as error: errors.append(repr(error))
                        require(not errors,'Isolated complete-owner cleanup failed: '+repr(errors))
        verify_sources(output,frozen)
        report.update(status='PASS',observations=identity(output/'observations.jsonl.gz'),events=identity(output/'events.jsonl'),
            complete_roots_and_loaded_text_checked_each_call=True,independent_actual_output_owners=True,
            actual_C_struct_field_bytes_each_call=True,persistent_original_C_struct_address_retained=True,
            native_access_order_equivalence_claimed=False)
    except BaseException as error:
        failure=error; report.update(status='FAIL',error=repr(error),traceback=traceback.format_exc())
    finally:
        errors=[]
        if retained is not None:
            for buffer in retained:
                try: buffer.close()
                except BaseException as error: errors.append(repr(error))
        for library in loaded.values():
            try: library.close()
            except BaseException as error: errors.append(repr(error))
        if errors:
            report.update(status='FAIL',cleanup_errors=errors)
            if failure is None: failure=ValueError('Native cleanup failed: '+repr(errors))
        if not load_observer.active: report['load_attempts']=load_observer.receipt()
        report['output_files']=artifacts(output); save(output/'report.json',report)
    if failure is not None: raise failure
    try:
        verify_part(output/'report.json')
    except BaseException as error:
        report.update(status='FAIL',error=repr(error),traceback=traceback.format_exc(),
                      failure_stage='final-saved-part-verification')
        report['output_files']=artifacts(output); save(output/'report.json',report)
        raise
    return report

def collect_candidates(candidates,row,checked,prior):
    spec=row['spec']; case=spec['case']; c=row['original_c']; raw=spec['group']=='raw-pointer'
    tags=[]
    if raw: tags.append('raw')
    elif spec['variant']=='correct':
        if c['called']:
            tags.append('to_tm')
            year=int.from_bytes(bytes.fromhex(adapter.fields_from_memory(c['after'],case)['tm_year']),
                                'little',signed=True)
            if not -(1<<31)<=year<(1<<31): tags.append('wide-year')
            if prior is not None and case['caller_updates']: tags.append('retained')
        else: tags.append('refusal')
    elif spec['variant']=='status-plus-u32':
        tags.append('status-plus-u32')
    for tag in tags:
        if tag not in candidates: candidates[tag]={'row':copy.deepcopy(row),'prior':copy.deepcopy(prior)}

def verify_part(path):
    path=Path(path).resolve(); report=strict(path.read_bytes()); output=Path(report['output'])
    require(path==output/'report.json' and report['schema']==SCHEMA+'.part' and report['status']=='PASS',
            'Incomplete timeconv native part')
    verify_sources(output,report['source_inputs']); require(exact(report['runtime'],runtime_identity()),'Native runtime changed')
    for key in ('build_report','reference_report','observations','events'): transport.check_identity(report[key])
    require(Path(report['observations']['path'])==output/'observations.jsonl.gz' and
            Path(report['events']['path'])==output/'events.jsonl','Native journal locations changed')
    require(exact(report['output_files'],artifacts(output)),'Complete native output inventory changed')
    built=verify_build(report['build_report']['path']); ref=reference.verify(report['reference_report']['path'])
    protected=report['protected']; require(type(protected) is bool,'Exact protected mode required')
    variants=('correct',) if protected else tuple(variant_sources())
    require(set(report['libraries'])==set(variants)|{'original_c'} and
            type(report['subject_library_loads']) is int and report['subject_library_loads']==len(variants) and
            type(report['original_c_library_loads']) is int and report['original_c_library_loads']==1,
            'Actual sealed-library inventory changed')
    for variant in variants:
        graph=strict(Path(built['builds'][variant]['path']).read_bytes())
        verify_library(report['libraries'][variant],graph['library']['path'],EXPORTS,hia=True)
    verify_library(report['libraries']['original_c'],ref['library']['path'],adapter.c_exports(),hia=False)
    loads=report['load_attempts']; transport.check_identity(loads['journal'])
    require(Path(loads['journal']['path'])==output/'load-attempts.jsonl' and
            loads['scope_completed'] is True and loads['active'] is False and type(loads['attempts']) is int and
            loads['attempts']==len(variants)+1 and
            loads['observation']=='actual ctypes.dlopen audit attempts; success requires sealed receipts',
            'Actual library-load attempts incomplete')
    expected_loads=[{'index':i,'event':'ctypes.dlopen','path':report['libraries'][name]['sealed_path']}
                    for i,name in enumerate((*variants,'original_c'))]
    require(exact([strict(line) for line in Path(loads['journal']['path']).read_text().splitlines()],expected_loads),
            'Library-load attempt sequence changed')
    bindings={name:row['binding'] for name,row in report['libraries'].items()}
    counts=Counter({key:0 for key in COUNT_KEYS}); groups=Counter(); candidates={}
    operations={name:0 for name in catalog.EXPORTS}; c_operations=dict(operations)
    prior=None; retained_index=None; c_state=None
    with gzip.open(output/'observations.jsonl.gz','rt') as journal,(output/'events.jsonl').open() as events:
        for index,spec in enumerate(adapter.plan(author.source(),protected)):
            try: row=strict(next(journal))
            except StopIteration as error: raise ValueError('Missing actual complete-state observation') from error
            case=spec['case']; persistent=spec['group']=='persistent'; raw=spec['group']=='raw-pointer'
            if persistent:
                if retained_index is None:
                    require(case['retained_step']==0 and not case['caller_updates'],'Initial retained state has caller mutations')
                    retained_index=index; c_state=list(case['roots_hex'])
                else: c_state=adapter.updated_roots(c_state,case['caller_updates'])
                before=c_state; allocation_index=retained_index
            else:
                before=None if raw else list(case['roots_hex'])
                allocation_index=index
            checked=adapter.verify_row(row,spec,index,bindings,before,
                                       protected=protected,allocation_index=allocation_index)
            for side in ('hia','original_c'): verify_events(events,row,side)
            counts.update(observation_counts(row,checked,prior if persistent else None)); groups[spec['group']]+=1
            operations[case['operation']]+=1
            c_operations[case['operation']]+=int(row['original_c'] is not None and row['original_c']['called'])
            collect_candidates(candidates,row,checked,prior if persistent else None)
            if persistent:
                prior=row
                c_state=adapter.logical_roots_from_memory(row['original_c']['after'])
        require(journal.read()=='' and events.read()=='','Trailing or missing actual FFI observations')
    for key in COUNT_KEYS:
        require(type(report[key]) is int and report[key]==counts[key],'Actual observation count differs: '+key)
    for side in ('hia','original_c'):
        require(type(report[side+'_attempts']) is int and type(report[side+'_returns']) is int and
                report[side+'_attempts']==report[side+'_returns']==counts[side+'_calls'],
                'Incomplete actual attempt/return pairs')
    require(exact(report['hia_by_operation'],operations) and exact(report['c_by_operation'],c_operations),
            'Actual per-operation counts changed')
    for key in ('complete_roots_and_loaded_text_checked_each_call','independent_actual_output_owners',
                'actual_C_struct_field_bytes_each_call'):
        require(report[key] is True,'Required complete output-owner gate missing')
    require(report['persistent_original_C_struct_address_retained'] is True and
            report['native_access_order_equivalence_claimed'] is False and report['default_runtime_adopted'] is False and
            report['full_linux_acceptance']=='HOLD' and all(type(report[k]) is int and report[k]==0 for k in
            ('new_hia_compilers','new_native_gate_calls','guest_executions')),'Native scope changed')
    controls=saved_controls(candidates,bindings,protected=protected)
    return {'status':'PASS','counts':dict(counts),'groups':dict(groups),'hia_by_operation':operations,
            'c_by_operation':c_operations,'saved_observation_controls':controls,'new_subject_calls':0,
            'new_original_c_calls':0,'new_compilers':0,'new_library_loads':0,'new_guests':0}

def _set(value,path,replacement):
    for key in path[:-1]: value=value[key]
    value[path[-1]]=replacement

def _flip(item,at):
    data=bytearray.fromhex(item['complete_hex']); data[at]^=1; item['complete_hex']=data.hex()

def saved_controls(candidates,libraries,*,protected):
    need={'to_tm','refusal','wide-year'}|({'raw'} if protected else {'retained','status-plus-u32'})
    require(need<=set(candidates),'Missing actual saved-control witness')
    definitions=[]
    def add(name,tag,path,value): definitions.append((name,tag,'saved-record',path,value))
    base=candidates['to_tm']['row']; case=base['spec']['case']
    add('HIA-return-bool','to_tm',['hia','value'],True)
    add('HIA-return-float','to_tm',['hia','value'],float(base['hia']['value']))
    add('HIA-return-plus-u32','to_tm',['hia','value'],base['hia']['value']+(1<<32))
    add('C-void-integer','to_tm',['original_c','value'],0)
    add('C-void-bool','to_tm',['original_c','value'],False)
    add('HIA-entry','to_tm',['hia','entry'],'unrelated_entry')
    add('C-entry','to_tm',['original_c','entry'],'unrelated_entry')
    add('HIA-signature-width','to_tm',['hia','signature','parameters',2],'signed-int32')
    add('C-signature-result','to_tm',['original_c','signature','result'],'unsigned-u64')
    add('C-signature-offset','to_tm',['original_c','signature','parameters',1],'unsigned-int32')
    add('C-signature-seconds','to_tm',['original_c','signature','parameters',0],'signed-long64')
    add('HIA-pointer','to_tm',['hia','argv',0],0)
    add('HIA-capture-length','to_tm',['hia','argv',1],case['views'][0]['length']+1)
    add('HIA-raw-seconds-narrowed','to_tm',['hia','argv',2],case['raw_seconds']&((1<<32)-1))
    add('HIA-raw-offset-narrowed','to_tm',['hia','argv',3],case['raw_offset']&((1<<32)-1))
    add('C-seconds-unconverted-raw','to_tm',['original_c','argv',0],case['raw_seconds'])
    add('C-offset-unconverted-raw','to_tm',['original_c','argv',1],case['raw_offset'])
    add('C-offset-false-register-high32','to_tm',['original_c','argv',1],base['original_c']['argv'][1]+(1<<32))
    add('C-output-pointer','to_tm',['original_c','argv',2],0)
    add('C-output-alignment','to_tm',['original_c','argv',2],base['original_c']['argv'][2]+1)
    add('C-argument-order','to_tm',['original_c','argv'],list(reversed(base['original_c']['argv'])))
    add('actual-row-index-type','to_tm',['index'],float(base['index']))
    add('capture-alignment-plan','to_tm',['spec','alignment_offsets'],[case['views'][0]['offset']+1])
    for side in ('hia','original_c'):
        definitions.append((side+'-complete-prefix','to_tm','guard',side,None))
        definitions.append((side+'-struct-padding','to_tm','struct-padding',side,None))
        definitions.append((side+'-calendar-field-byte','to_tm','field-byte',side,None))
        definitions.append((side+'-wide-year-high32','wide-year','year-high32',side,None))
        add(side+'-saved-complete-size','to_tm',[side,'after','roots',0,'description','bytes'],
            base[side]['after']['roots'][0]['description']['bytes']+1)
        add(side+'-saved-mapping-readonly','to_tm',[side,'before','roots',0,'description','readonly_mapping'],True)
        add(side+'-loaded-text-binding','to_tm',[side,'library_after','text_sha256'],'0'*64)
        for field,value in (('value',False),('index',True)):
            definitions.append((side+'-event-'+field,'to_tm','ffi-event',(side,'return',field),value))
        for field,value in (('entry','unrelated_entry'),('argv',[]),('signature',{})):
            definitions.append((side+'-event-'+field,'to_tm','ffi-event',(side,'attempt',field),value))
    definitions.append(('C-internal-alignment-padding','to_tm','C-padding',None,None))
    definitions.append(('physical-HIA-C-owner-overlap','to_tm','overlap',None,None))
    add('refusal-HIA-status','refusal',['hia','value'],0)
    add('refusal-C-must-skip','refusal',['original_c','called'],True)
    add('refusal-C-argv-must-be-None','refusal',['original_c','argv'],[])
    add('refusal-C-value-must-be-None','refusal',['original_c','value'],0)
    definitions.append(('refusal-C-owner-unchanged','refusal','guard','original_c',None))
    if protected:
        for side in ('hia','original_c'):
            definitions.append((side+'-full-guard-page-span','to_tm','guard-span',side,None))
        add('raw-NULL-pointer','raw',['hia','argv',0],1)
        add('raw-no-owner','raw',['hia','before','roots'],[{}])
        add('raw-no-C','raw',['original_c'],{})
        add('raw-return-type','raw',['hia','value'],False)
        add('raw-C-before-none','raw',['c_before_roots_hex'],[])
    else:
        add('wide-incorrect-status-not-masked','status-plus-u32',['hia','value'],0)
        definitions.append(('retained-owner-generation','retained','generation',None,None))
        definitions.append(('retained-C-actual-caller-update','retained','C-caller-update',None,None))
        definitions.append(('retained-C-internal-padding','retained','C-padding',None,None))
        definitions.append(('retained-C-struct-padding','retained','struct-padding','original_c',None))
        definitions.append(('retained-HIA-struct-padding','retained','struct-padding','hia',None))
    receipts=[]
    for name,tag,kind,path,value in definitions:
        candidate=candidates[tag]; original=candidate['row']; bad=copy.deepcopy(original)
        events=expected_events(original,'hia')+expected_events(original,'original_c')
        changed_events=copy.deepcopy(events)
        if kind=='saved-record': _set(bad,path,value)
        elif kind=='ffi-event':
            side,which,field=path
            position=(0 if side=='hia' else 2)+(1 if which=='return' else 0)
            changed_events[position][field]=value
        elif kind=='guard': _flip(bad[path]['after']['roots'][0],0)
        elif kind in ('struct-padding','field-byte','year-high32'):
            item=bad[path]['after']['roots'][0]
            begin=item['description']['offset']+item['logical_offset']+bad['spec']['case']['views'][0]['offset']
            if kind=='year-high32':
                raw=bytearray.fromhex(item['complete_hex']); raw[begin+28:begin+32]=bytes(4)
                item['complete_hex']=raw.hex()
            else:
                _flip(item,begin+(20 if kind=='struct-padding' else 0))
        elif kind=='C-padding':
            item=bad['original_c']['after']['roots'][0]
            # Seven real bytes belong to the C projection, independently of the logical owner.
            at=item['description']['offset']+(0 if item['logical_offset'] else item['logical_bytes'])
            _flip(item,at)
        elif kind=='overlap':
            h=bad['hia']['before']['roots'][0]['description']
            for phase in ('before','after'):
                desc=bad['original_c'][phase]['roots'][0]['description']
                delta=h['base']-desc['base']; desc['base']+=delta; desc['body_address']+=delta
        elif kind=='guard-span':
            for phase in ('before','after'):
                desc=bad[path][phase]['roots'][0]['description']
                desc['base']=desc['body_address']
        elif kind=='generation': bad['hia']['before']['allocation_index']=bad['index']
        elif kind=='C-caller-update':
            bad['c_before_roots_hex']=adapter.logical_roots_from_memory(candidate['prior']['original_c']['after'])
        else: raise ValueError('Unknown saved-control operation')
        require(not exact(bad,original) or not exact(changed_events,events),'No-op saved control '+name)
        rejected=None
        try:
            adapter.verify_row(bad,original['spec'],original['index'],libraries,
                original['c_before_roots_hex'],protected=protected,
                allocation_index=original['hia']['before']['allocation_index'])
            if candidate['prior'] is not None: adapter.verify_retained_transition(candidate['prior'],bad)
            stream=io.StringIO(''.join(exact_json(x)+'\n' for x in changed_events))
            verify_events(stream,bad,'hia'); verify_events(stream,bad,'original_c')
            require(stream.read()=='','Trailing FFI event')
        except (ValueError,KeyError,TypeError,IndexError) as error: rejected=repr(error)
        require(rejected is not None,'Corruption control accepted: '+name)
        receipts.append({'name':name,'kind':kind,'actual_case':original['spec']['case']['id'],
            'actual_row_sha256':sha(exact_json(original).encode()),'rejected':True,'error':rejected})
    require(len({x['name'] for x in receipts})==len(receipts),'Duplicate control name')
    return receipts

def protected_argv(output,build_path,reference_path):
    return [str(Path(sys.executable).resolve()),'-I','-S','-B',str(Path(__file__).resolve()),
        '--protected',str(Path(build_path).resolve()),'--reference-report',str(Path(reference_path).resolve()),
        '--output',str(Path(output).resolve()/'observed')]

def protected_process(output,build_path,reference_path):
    audit.deny_subject_execution('timeconv-protected-process')
    output=Path(output).resolve(); output.mkdir(parents=True,exist_ok=False)
    argv=protected_argv(output,build_path,reference_path)
    environment={'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C','TMPDIR':str(output)}
    result=dict(argv=argv,cwd=str(ROOT),environment=environment,timeout_seconds=900,
        start_new_session=True,stdin='DEVNULL',started=False,popen_attempted=False,pid=None,
        exit=None,terminal_observed=False,process_group_stopped=False,error=None,cleanup_events=[],
        signal_events=[],pending_signals_at_cutoff=[],stdout=None,stderr=None,status='PREPARING',
        report_path=str(output/'observed/report.json'))
    receipt=output/'process.json'; save(receipt,result)
    process=None; failure=None; installed={}; old_mask=None; phase='preparation'; began=time.monotonic_ns()
    def interrupted(number,frame):
        result['signal_events'].append({'signal':number,'phase':phase,'monotonic_ns':time.monotonic_ns()})
    try:
        for number in SIGNALS:
            installed[number]=signal.getsignal(number); signal.signal(number,interrupted)
        with (output/'stdout').open('xb') as stdout,(output/'stderr').open('xb') as stderr:
            if result['signal_events']: raise InterruptedError('Cancelled before protected launch')
            result['popen_attempted']=True
            process=subprocess.Popen(argv,cwd=ROOT,env=environment,stdin=subprocess.DEVNULL,
                stdout=stdout,stderr=stderr,start_new_session=True)
            result.update(started=True,pid=process.pid,status='RUNNING'); save(receipt,result); phase='wait'
            deadline=time.monotonic()+900
            while True:
                if result['signal_events']: raise InterruptedError('Protected worker cancellation requested')
                if os.waitid(os.P_PID,process.pid,os.WEXITED|os.WNOHANG|os.WNOWAIT) is not None: break
                if time.monotonic()>=deadline: raise subprocess.TimeoutExpired(argv,900)
                time.sleep(0.02)
    except BaseException as error: failure=error
    finally:
        phase='cleanup'
        for attempt in (1,2):
            try:
                stopped=processes.stop_process_group(process)
                result['cleanup_events'].append({'attempt':attempt,'stopped':stopped,'error':None})
                result['process_group_stopped']=stopped; break
            except BaseException as error:
                result['cleanup_events'].append({'attempt':attempt,'stopped':False,'error':repr(error)})
                if failure is None: failure=error
                if process is None or process.returncode is not None: break
        try:
            old_mask=signal.pthread_sigmask(signal.SIG_BLOCK,SIGNALS)
            result['pending_signals_at_cutoff']=sorted(set(signal.sigpending())&set(SIGNALS))
            if (result['signal_events'] or result['pending_signals_at_cutoff']) and failure is None:
                failure=InterruptedError('Protected worker cancelled before terminal cutoff')
            result.update(exit=None if process is None else process.returncode,
                terminal_observed=process is not None and type(process.returncode) is int,
                error=None if failure is None else repr(failure),elapsed_ns=time.monotonic_ns()-began,
                stdout=identity(output/'stdout') if (output/'stdout').is_file() else None,
                stderr=identity(output/'stderr') if (output/'stderr').is_file() else None)
            result['status']='PASS' if failure is None and result['exit']==0 and result['terminal_observed'] and result['process_group_stopped'] else 'FAIL'
            save(receipt,result)
        finally:
            for number,handler in installed.items(): signal.signal(number,handler)
            if old_mask is not None: signal.pthread_sigmask(signal.SIG_SETMASK,old_mask)
    if failure is not None: raise failure
    verify_protected_process(result,output,build_path,reference_path)
    return result

def verify_protected_process(row,output,build_path,reference_path):
    output=Path(output).resolve()
    require(exact(row['argv'],protected_argv(output,build_path,reference_path)) and row['cwd']==str(ROOT) and
        exact(row['environment'],{'PATH':'/usr/bin:/bin','LANG':'C','LC_ALL':'C','TMPDIR':str(output)}) and
        type(row['timeout_seconds']) is int and row['timeout_seconds']==900 and row['start_new_session'] is True and
        row['stdin']=='DEVNULL','Protected worker launch contract changed')
    require(row['started'] is True and row['popen_attempted'] is True and type(row['pid']) is int and row['pid']>0 and
        type(row['exit']) is int and row['exit']==0 and row['terminal_observed'] is True and
        row['process_group_stopped'] is True and row['status']=='PASS' and row['error'] is None,
        'Protected child lacks complete actual process success')
    require(exact(row['cleanup_events'],[{'attempt':1,'stopped':True,'error':None}]) and
        exact(row['signal_events'],[]) and exact(row['pending_signals_at_cutoff'],[]) and
        type(row['elapsed_ns']) is int and row['elapsed_ns']>=0,'Protected cancellation/cleanup differs')
    for key in ('stdout','stderr'):
        require(exact(row[key],identity(output/key)),'Complete protected process stream changed')
    require(not (output/'stderr').read_bytes() and row['report_path']==str(output/'observed/report.json'),
        'Protected process diagnostics or result location differs')
    require(exact(strict((output/'process.json').read_bytes()),row),'Protected saved process identity changed')

def campaign(output,build_path):
    audit.deny_subject_execution('timeconv-native-campaign')
    output=Path(output).resolve(); output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=SCHEMA,status='RUNNING',output=str(output),build_report=identity(build_path),
        new_hia_compilers=0,new_native_gate_calls=0,guest_executions=0,
        default_runtime_adopted=False,full_linux_acceptance='HOLD')
    save(output/'report.json',report)
    try:
        verify_build(build_path); original=reference.build(output/'linux-reference')
        report['reference_report']=identity(output/'linux-reference/report.json'); save(output/'report.json',report)
        ordinary=run_part(output/'ordinary',build_path,report['reference_report']['path'])
        report['ordinary_report']=identity(output/'ordinary/report.json'); save(output/'report.json',report)
        child=protected_process(output/'protected',build_path,report['reference_report']['path'])
        report['protected_process']=identity(output/'protected/process.json')
        report['protected_report']=identity(child['report_path'])
        protected=strict(Path(child['report_path']).read_bytes()); parts=(ordinary,protected)
        totals={key:sum(part[key] for part in parts) for key in TOTAL_KEYS}
        operations={key:{name:sum(part[key][name] for part in parts) for name in catalog.EXPORTS}
                    for key in ('hia_by_operation','c_by_operation')}
        report.update(status='PASS',**totals,**operations,original_c_compilations=original['original_c_compilations'],
            original_c_driver_processes=original['compiler_driver_processes_started'],
            protected_hia_calls=protected['hia_calls'],protected_original_c_calls=protected['original_c_calls'],
            planned_inventory=planned(),output_files=artifacts(output))
        save(output/'report.json',report); verify_report(output/'report.json'); return report
    except BaseException as error:
        report.update(status='FAIL',error=repr(error),traceback=traceback.format_exc())
        save(output/'report.json',report); raise

def verify_report(path):
    path=Path(path).resolve(); report=strict(path.read_bytes()); output=Path(report['output'])
    require(path==output/'report.json' and report['schema']==SCHEMA and report['status']=='PASS',
            'Incomplete actual timeconv campaign')
    for key in ('build_report','reference_report','ordinary_report','protected_report','protected_process'):
        transport.check_identity(report[key])
    require(exact(report['output_files'],artifacts(output)),'Whole campaign artifact inventory changed')
    built=verify_build(report['build_report']['path']); original=reference.verify(report['reference_report']['path'])
    parts=[strict(Path(report[key]['path']).read_bytes()) for key in ('ordinary_report','protected_report')]
    verified=[verify_part(report[key]['path']) for key in ('ordinary_report','protected_report')]
    require(parts[0]['protected'] is False and parts[1]['protected'] is True,'Native part modes changed')
    for part in parts:
        require(exact(part['build_report'],report['build_report']) and
                exact(part['reference_report'],report['reference_report']),'Part substituted another build/reference')
    for key,relative in (('ordinary_report','ordinary/report.json'),('protected_report','protected/observed/report.json'),
            ('protected_process','protected/process.json'),('reference_report','linux-reference/report.json')):
        require(Path(report[key]['path'])==output/relative,'Campaign-local result identity changed')
    child=strict(Path(report['protected_process']['path']).read_bytes())
    verify_protected_process(child,output/'protected',report['build_report']['path'],report['reference_report']['path'])
    for key in TOTAL_KEYS:
        require(type(report[key]) is int and report[key]==sum(part[key] for part in parts),'Actual campaign count differs: '+key)
    for key in ('hia_by_operation','c_by_operation'):
        expected={name:sum(part[key][name] for part in parts) for name in catalog.EXPORTS}
        require(exact(report[key],expected),'Actual per-operation count differs')
    require(report['hia_calls']==report['hia_attempts']==report['hia_returns'] and
            report['original_c_calls']==report['original_c_attempts']==report['original_c_returns'],
            'Actual FFI attempt/return pairs are incomplete')

    require(type(report['original_c_compilations']) is int and
            report['original_c_compilations']==original['original_c_compilations']==2 and
            type(report['original_c_driver_processes']) is int and
            report['original_c_driver_processes']==original['compiler_driver_processes_started']==7 and
            report['subject_library_loads']==len(variant_sources())+1 and report['original_c_library_loads']==2,
            'Actual compiler/load scopes differ')
    require(report['protected_hia_calls']==parts[1]['hia_calls'] and
            report['protected_original_c_calls']==parts[1]['original_c_calls'],'Protected actual call counts differ')
    require(exact(report['planned_inventory'],planned()) and
            report['hia_calls']==report['planned_inventory']['hia'] and
            report['original_c_calls']==report['planned_inventory']['original_c'],'Actual calls did not complete the plan')
    require(all(type(report[k]) is int and report[k]==0 for k in ('new_hia_compilers','new_native_gate_calls','guest_executions')) and
            report['default_runtime_adopted'] is False and report['full_linux_acceptance']=='HOLD','Campaign scope changed')
    return {'schema':SCHEMA+'.replay','status':'PASS','original_report':identity(path),
        'replayed_hia_calls':report['hia_calls'],'replayed_original_c_calls':report['original_c_calls'],
        'parts':verified,'hia_build_processes':built['hia_compiler_processes'],
        'new_subject_calls':0,'new_original_c_calls':0,'new_compilers':0,'new_library_loads':0,'new_guests':0,
        'default_runtime_adopted':False,'full_linux_acceptance':'HOLD'}

def saved_replay(output,path):
    output=Path(output).resolve(); output.mkdir(parents=True,exist_ok=False)
    result={'schema':SCHEMA+'.replay','status':'RUNNING','original_report':identity(path)}
    save(output/'report.json',result); guard=None
    try:
        campaign_report=strict(Path(path).read_bytes()); transport.check_identity(campaign_report['build_report'])
        built=strict(Path(campaign_report['build_report']['path']).read_bytes()); libraries={}
        for variant,row in built['builds'].items():
            transport.check_identity(row)
            libraries[variant]=strict(Path(row['path']).read_bytes())['library']['path']
        require(set(libraries)==set(variant_sources()),'Incomplete static-decoder inventory')
        guard=audit.ReplayAudit(libraries,native.trusted_decoder(),native.stack.decode,event_path=output/'execution-audit.jsonl')
        with guard: result=verify_report(path)
        receipt=guard.receipt()
        require(receipt['static_decoder_subprocess_attempts']==3*len(libraries) and receipt['rejected_attempts']==0 and
                receipt['scope_completed'] is True and receipt['active'] is False,'Audited saved execution boundary changed')
        result['execution_audit']=receipt; result['execution_audit_journal']=identity(output/'execution-audit.jsonl')
        save(output/'report.json',result); return result
    except BaseException as error:
        result.update(status='FAIL',error=repr(error),traceback=traceback.format_exc())
        if guard is not None: result['execution_audit']=guard.receipt()
        save(output/'report.json',result); raise

def main():
    parser=argparse.ArgumentParser(description=__doc__); mode=parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--plan',action='store_true'); mode.add_argument('--build',action='store_true')
    mode.add_argument('--run',type=Path); mode.add_argument('--replay',type=Path); mode.add_argument('--protected',type=Path)
    parser.add_argument('--output',type=Path); parser.add_argument('--core-compiler',type=Path)
    parser.add_argument('--disjoint-compiler-dir',type=Path); parser.add_argument('--reference-report',type=Path)
    args=parser.parse_args()
    require(sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode,'Use -I -S -B Python')
    if args.plan: result=planned()
    else:
        require(args.output is not None,'Fresh external output directory required')
        if args.build:
            require(args.core_compiler and args.disjoint_compiler_dir,'Original qualified compiler paths required')
            result=build(args.output,args.core_compiler,args.disjoint_compiler_dir)
        elif args.run: result=campaign(args.output,args.run)
        elif args.protected:
            require(args.reference_report,'Protected part requires the actual original-C build')
            result=run_part(args.output,args.protected,args.reference_report,protected=True)
        else: result=saved_replay(args.output,args.replay)
    print(json.dumps(result if args.plan else {key:result[key] for key in
        ('schema','status','hia_calls','original_c_calls','replayed_hia_calls','replayed_original_c_calls') if key in result},sort_keys=True))

if __name__=='__main__': main()


