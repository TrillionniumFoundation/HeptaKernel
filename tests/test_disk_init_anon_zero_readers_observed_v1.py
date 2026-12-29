#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Observe every original ordinary zero-reader helper call on host-owned buffers.

This companion reuses the existing helper shared object. The original complete
zero owner is neither compiled nor loaded. Every recorded output is read from
the actual call and resident allocation, before the original assertions run.
"""
from __future__ import annotations
import argparse,ctypes as C,fcntl,gzip,json,os,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Ordinary helper observation requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tests'))
import disk_init_anon_zero_readers_observed_v1_support as s

class Store:
    def __init__(self,output):
        self.output=output;self.rows={};(output/'payloads').mkdir()
    def put(self,actual):
        actual=bytes(actual);digest=s.sha(actual)
        if digest not in self.rows:
            relative='payloads/'+digest+'.bin.gz'
            (self.output/relative).write_bytes(gzip.compress(actual,mtime=0))
            self.rows[digest]=dict(path=relative,bytes=len(actual),sha256=digest)
        return digest
    def allocation(self,actual,capacity):
        return {key:self.put(raw) for key,raw in s.split_allocation(actual,capacity).items()}

class Observer:
    def __init__(self,function,store,trace):
        self.function=function;self.store=store;self.trace=trace;self.calls=0
        self.root_bytes=0;self.guard_bytes=0;self.groups=[]
    def __call__(self,pointer,offset,kind):
        frame=sys._getframe(1)
        s.require(frame.f_code.co_name=='execute' and frame.f_code.co_filename=='<frozen original zero-reader schedule>',
                  'Only original execute may dispatch the ordinary helper')
        context=dict(frame.f_locals);owner=context['owner'];capacity=context['capacity'];size=context['size']
        s.require(pointer==context['pointer']==C.addressof(owner)+32 and pointer%8==0,'Actual owned host root')
        s.require(kind==(0 if size==1 else 1) and offset==context['offset'],'Original scalar dispatch')
        s.require(size in (1,8) and 0<=offset<=capacity-size,'Valid original helper offset')
        s.require(all((i&~3)+4<=capacity for i in range(offset,offset+size)),'All loads remain in host backing')
        before=bytes(owner)
        observed_before=self.store.allocation(before,capacity)
        # The only subject invocation in this companion.
        returned=int(self.function(pointer,offset,kind))
        after=bytes(owner)
        observed_after=self.store.allocation(after,capacity)
        row=dict(index=self.calls,case=dict(pattern=context['pattern_index'],capacity=capacity,
            offset=offset,size=size,kind=kind,endpoint=bool(context['endpoint']),
            logical_used=offset+size if context['endpoint'] else None),
            arguments=[pointer,offset,kind],
            allocation=dict(base=C.addressof(owner),pointer=pointer,bytes=len(owner),
                            root_bytes=capacity,guard_bytes_each=32),
            before=observed_before,after=observed_after,return_u64=returned)
        self.trace.write(json.dumps(row,sort_keys=True,separators=(',',':'))+'\n')
        self.trace.flush()
        self.calls+=1;self.root_bytes+=capacity;self.guard_bytes+=64
        group=(context['pattern_index'],capacity)
        if not self.groups or tuple(self.groups[-1]['case'])!=group:
            self.groups.append(dict(case=list(group),first_call=row['index'],allocation=row['allocation']))
        s.check_row(row,context,before,after,returned)
        return returned

def run(args):
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    report=dict(schema=s.SCHEMA,status='FAIL',existing_helper_only=True,
        complete_zero_entry_calls=0,page_zero_operations=0,control_register_or_msr_accesses=0,
        actual_guest_executions=0,new_HIA_compilations=0,new_native_links=0,
        host_physical_provenance_claimed=False,runtime_qualified=False,default_runtime_adopted=False,
        full_linux_acceptance='HOLD',actual_native_calls=0,per_call_records=0)
    observer=None;fd=None
    try:
        material,origins=s.capture_material(args.original_report)
        binding,parsed=s.helper_binding(material)
        report['helper_binding']=binding;report['schedule_binding']=s.schedule_binding(material['original_test'])
        report['material']={};report['original_identities']={}
        (output/'retained').mkdir()
        for name,raw in material.items():
            relative='retained/'+name+'.bin';(output/relative).write_bytes(raw)
            report['material'][name]=relative;report['original_identities'][name]=s.identity(origins[name])
        for path in (Path(__file__).resolve(),Path(s.__file__).resolve()):
            relative=path.relative_to(ROOT);target=output/'inputs'/relative
            target.parent.mkdir(parents=True,exist_ok=True);target.write_bytes(path.read_bytes())
        report['source_inputs']={str(path.relative_to(ROOT)):s.identity(path)
            for path in (Path(__file__).resolve(),Path(s.__file__).resolve())}
        report['python']=dict(version=sys.version,executable=s.identity(Path(sys.executable).resolve()))
        helper_dir=Path(json.loads(material['original_report'])['helper_compile']['path']).parent
        artifact_rows={}
        for path in sorted(helper_dir.iterdir()):
            if path.is_file():
                relative='original-helper-artifacts/'+path.name;destination=output/relative
                destination.parent.mkdir(exist_ok=True);destination.write_bytes(path.read_bytes())
                artifact_rows[relative]=s.identity(path)
        report['original_helper_artifacts']=artifact_rows
        # Load only the unchanged standalone reader from a sealed in-memory file.
        fd=os.memfd_create('heptakernel-ordinary-zero-readers',os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING)
        with os.fdopen(os.dup(fd),'wb') as stream:
            stream.write(material['helper_library']);stream.flush()
        seals=fcntl.F_SEAL_WRITE|fcntl.F_SEAL_GROW|fcntl.F_SEAL_SHRINK|fcntl.F_SEAL_SEAL
        fcntl.fcntl(fd,fcntl.F_ADD_SEALS,seals)
        s.require(fcntl.fcntl(fd,fcntl.F_GET_SEALS)==15,'Immutable helper library load bytes')
        permitted='/proc/self/fd/'+str(fd);events=[]
        def audit(event,values):
            if event=='ctypes.dlopen':
                s.require(values[0]==permitted and not events,'Only the ordinary helper library may load')
                events.append(dict(event=event,selected_helper=True))
            if event in ('subprocess.Popen','os.system','os.fork','os.forkpty','os.posix_spawn','os.exec'):
                raise AssertionError('No compiler, guest, fork or subprocess in this helper campaign')
        sys.addaudithook(audit)
        library=C.CDLL(permitted)
        function=getattr(library,s.SYMBOL);function.argtypes=[C.c_uint64]*3;function.restype=C.c_uint64
        load=C.cast(function,C.c_void_p).value-parsed['symbols'][s.SYMBOL]['value']
        text=parsed['sections']['.text']
        before_text=C.string_at(load+text['address'],text['size'])
        s.same(before_text,text['data'],'Actual loaded helper text before calls')
        store=Store(output);trace_path=output/'calls.jsonl.gz'
        with gzip.open(trace_path,'wt',encoding='utf-8') as trace:
            observer=Observer(function,store,trace)
            counts,cases=s.run_schedule(material['original_test'],C,observer)
        after_text=C.string_at(load+text['address'],text['size'])
        s.same(after_text,before_text,'Actual loaded helper text after calls')
        s.same(counts,s.COUNTS,'All original schedule counters')
        s.same(cases,json.loads(material['original_report'])['cases'],'All four original case groups')
        s.require(observer.calls==32580 and len(observer.groups)==4,'Complete actual helper sequence')
        for name,path in origins.items():s.same(path.read_bytes(),material[name],'Original input unchanged: '+name)
        for name,row in report['source_inputs'].items():s.same(s.identity(ROOT/name),row,'Companion source unchanged')
        report.update(status='PASS',actual_native_calls=observer.calls,per_call_records=observer.calls,
            original_schedule_counts=counts,original_cases=cases,allocation_groups=observer.groups,
            payloads=store.rows,trace='calls.jsonl.gz',saved_before_root_bytes=observer.root_bytes,
            saved_after_root_bytes=observer.root_bytes,saved_before_guard_bytes=observer.guard_bytes,
            saved_after_guard_bytes=observer.guard_bytes,original_schedule_and_oracle_unchanged=True,
            loaded_helper=dict(complete_text_bytes=text['size'],before_sha256=s.sha(before_text),
                               after_sha256=s.sha(after_text),sealed_memfd_load=True,linux_memfd_seals=15),
            loader_events=events,returned_values_observed_before_oracle_assertions=True,
            roots_and_guards_read_from_actual_allocation_before_and_after=True,
            hardware_readonly_pages_claimed=False,original_aggregate_run_relabelled=False)
        report['files']=s.file_manifest(output)
        s.validate_scope(report)
    except BaseException as error:
        report['error']=repr(error)
        if observer is not None:report['actual_native_calls']=report['per_call_records']=observer.calls
        raise
    finally:
        s.write_json(output/'report.json',report)
        if fd is not None:os.close(fd)
    return report

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--original-report',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();report=run(args)
    print(json.dumps(dict(status=report['status'],actual_native_calls=report['actual_native_calls'],
        per_call_records=report['per_call_records'],complete_zero_entry_calls=0,
        new_HIA_compilations=0,guest_executions=0,report=str(args.output.resolve()/'report.json')),sort_keys=True))
if __name__=='__main__':main()
