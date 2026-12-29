#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Observe actual ordinary HIA capture and compact private-preparation composition."""
from __future__ import annotations
import argparse,ctypes as C,json,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import disk_init_exec_capture_prepare_v1_build_support as native
import disk_init_exec_capture_prepare_v1_cases as model
import test_disk_init_exec_commit_prepare_compact_v1 as compact
import test_disk_init_production_exec_capture_v1 as producer
sha,identity,write_json=native.sha,native.identity,native.write_json
SCHEMA='heptakernel.disk-init-exec-capture-prepare-host.v1';G=64
def check_capture_graph(report):
    assert report['status']=='PASS';graph=report['host_graph']
    assert graph['transport']=='C-double' and graph['real_physical_transport'] is False
    assert len(graph['object_paths'])==len(graph['object_sha256'])==4
    assert identity(graph['library']['path'])==graph['library']
    assert Path(graph['source']['path']).read_text()==producer.TRANSPORT
    for name in ('source','object','compiler','linker'):
        assert identity(graph[name]['path'])==graph[name]
    for path,digest in zip(graph['object_paths'],graph['object_sha256'],strict=True):
        assert sha(Path(path).read_bytes())==digest
    assert graph['sealed_inputs']['object_sha256']==graph['object_sha256']
    assert graph['sealed_inputs']['immutable_memfd_inputs'] is True
    caller=Path(graph['object_paths'][0]).read_bytes()
    assert producer.support.contract.linked_binding(caller,graph['library']['path'],
      imports=producer.support.IMPORTS,exports=producer.support.EXPORTS)==graph['caller_binding']
    ordinary=[Path(p).read_bytes() for p in graph['object_paths'][1:3]]
    assert producer.support.planner.linked_bindings(ordinary,graph['library']['path'])==graph['ordinary_binding']
    return graph
class CaptureSession:
    def __init__(self,graph,store):
        self.graph=graph;self.harness=producer.Harness(graph);self.store=store
        self.roots=None;self.rows=[];self.text=producer.loaded_text(self.harness.library,self.harness.fn,graph['library']['path'])
    def invoke(self,case,*,reuse_work=False):
        case=dict(case,pages=dict(case['pages']))
        if self.roots is None:
            assert not reuse_work
            self.roots=[producer.Buffer(case[k],4200+i) for i,k in enumerate(('raw','owners','before'))]
        else:
            for i,k in enumerate(('raw','owners','before')):
                b=self.roots[i];assert len(b.data)==len(case[k])
                if i==2 and reuse_work:case[k]=b.read();continue
                full=b.guard+case[k]+b.guard;C.memmove(C.addressof(b.storage),full,len(full))
        pages={a:producer.Buffer(v,4300+i) for i,(a,v) in enumerate(sorted(case['pages'].items()))}
        before=[b.full() for b in self.roots];before_pages={a:b.full() for a,b in pages.items()}
        raw,owners,work=[x[G:-G] for x in before]
        expected=producer.reference.oracle(raw,owners,work,case['pages'],mode=case['mode'],trigger=case['trigger'])
        library=self.harness.library
        library.capture_transport_reset(case['mode'],case['trigger'])
        for a,b in pages.items():assert library.capture_transport_add(a,b.address,len(b.data))==0
        args=[v for b in self.roots for v in (b.address,len(b.data))]
        result=int(self.harness.fn(*args));after=[b.full() for b in self.roots]
        after_pages={a:b.full() for a,b in pages.items()}
        count=library.capture_transport_bytes();assert count%256==0 and count<=4096*256
        trace=C.string_at(library.capture_transport_trace(),count)
        allocated=[*self.roots,*pages.values()]
        intervals=sorted((b.address-G,b.address+len(b.data)+G) for b in allocated)
        assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
        row=dict(index=len(self.rows),name=case['name'],mode=case['mode'],trigger=case['trigger'],
          reuse_work=reuse_work,result=result,oracle_result=expected['status'],
          before=[self.store.put(x) for x in before],after=[self.store.put(x) for x in after],
          pages_before={str(a):self.store.put(v) for a,v in sorted(before_pages.items())},
          pages_after={str(a):self.store.put(v) for a,v in sorted(after_pages.items())},
          trace=self.store.put(trace),root_addresses=[b.address for b in self.roots],
          page_addresses={str(a):b.address for a,b in pages.items()},full_allocation_intervals=[list(x) for x in intervals],
          ordinary_HIA_objects=3,transport='C-double',physical_transport_executed=False)
        self.rows.append(row);write_json(self.store.output/'capture-calls.json',self.rows)
        assert result==expected['status'] and after[:2]==before[:2]
        assert after[2]==before[2][:G]+expected['output']+before[2][-G:]
        assert after_pages==before_pages and trace==expected['transport_trace']
        for a,b in zip(before,after,strict=True):assert a[:G]==b[:G] and a[-G:]==b[-G:]
        assert producer.loaded_text(self.harness.library,self.harness.fn,self.graph['library']['path'])==self.text
        return dict(index=row['index'],status=result,raw=after[0][G:-G],owners_before=before[1][G:-G],
          owners_after=after[1][G:-G],work=after[2][G:-G])
class AdapterSession:
    def __init__(self,library,store,label):
        self.path=library;self.store=store;self.label=label;self.rows=[]
        self.library=C.CDLL(str(library));self.fn=getattr(self.library,native.EXPORT)
        self.fn.argtypes=[C.c_uint64,C.c_void_p,C.c_uint64,C.c_void_p,C.c_uint64];self.fn.restype=C.c_uint64
        self.text=compact.loaded_text(self.library,self.fn,library,native.EXPORT)
        self.buffers=[producer.Buffer(bytes(n),4400+i) for i,n in enumerate((model.BINDING,model.PACKET))]
    def invoke(self,name,status,binding,packet,*,lengths=(model.BINDING,model.PACKET),
               provider=None,reuse_packet=False,descriptor=None):
        assert len(binding)==model.BINDING
        b,p=self.buffers
        C.memmove(C.addressof(b.storage),b.guard+binding+b.guard,len(binding)+2*G)
        if not reuse_packet:
            assert len(packet)==model.PACKET
            C.memmove(C.addressof(p.storage),p.guard+packet+p.guard,len(packet)+2*G)
        else:assert packet is None
        before=[x.full() for x in self.buffers]
        predicted,expected=model.predict(status,binding,before[1][G:-G],lengths,provider)
        result=int(self.fn(status,b.address,lengths[0],p.address,lengths[1]))
        after=[x.full() for x in self.buffers];allowed=False
        if result==0:allowed=model.get(after[1],G)==model.PREPMAGIC
        intervals=sorted((x.address-G,x.address+len(x.data)+G) for x in self.buffers)
        assert intervals[0][1]<=intervals[1][0]
        row=dict(index=len(self.rows),name=name,current_capture_status=status,result=result,
          oracle_result=predicted,provider_variant=provider,lengths=list(lengths),reuse_packet=reuse_packet,
          descriptor=descriptor,before=[self.store.put(x) for x in before],after=[self.store.put(x) for x in after],
          actual_addresses=[x.address for x in self.buffers],consumer_allowed=allowed,
          ready_present=model.get(after[1],G)==model.PREPMAGIC,
          complete_readonly_binding_unchanged=(before[0]==after[0]),full_allocation_intervals=[list(x) for x in intervals])
        self.rows.append(row);write_json(self.store.output/(self.label+'-calls.json'),self.rows)
        assert result==predicted and after[0]==before[0],(name,result,predicted)
        assert after[1]==before[1][:G]+expected+before[1][-G:],(name,'complete packet and guards')
        assert allowed==(result==0)
        assert compact.loaded_text(self.library,self.fn,self.path,native.EXPORT)==self.text
        return dict(status=result,packet=after[1][G:-G],row=row)
def adapter_variant(built,prepared,directory):
    directory.mkdir();role='prepare' if prepared['role']=='caller' else prepared['role']
    objects=dict(built['objects']);objects[role]=native.copied_object(prepared['object'],directory/'object')
    for name,row in objects.items():native.inspect_object(row,name)
    gate=directory/'admission';gate.mkdir()
    graph=native.unified.admit_and_link(Path(built['compilers']['core']['path']),gate,
      [Path(objects[r]['path']) for r in native.ROLES],exported=native.EXPORT,
      expected_object_sha256=[objects[r]['object_sha256'] for r in native.ROLES])
    library=graph['linked']['path']
    return dict(name=prepared['name'],role=role,objects=objects,graph=graph,library=identity(library),
      native_text_binding=native.text_bindings(objects,library),stack=native.measure_stack(library),
      gate_files={name:identity(gate/name) for name in ('bundle.bin','gate-output.bin','gate-workspace.bin')},
      reference_compact_library=prepared['library'])
def imported_sources():
    paths=set()
    for module in tuple(sys.modules.values()):
        name=getattr(module,'__file__',None)
        if name:
            path=Path(name).resolve()
            if path.is_relative_to(ROOT) and path.suffix=='.py':paths.add(path)
    return paths
def run(native_report,compact_report,capture_report,output):
    built=native.verify(json.loads(native_report.read_bytes()))
    qualified=json.loads(compact_report.read_bytes())
    assert qualified['schema']==compact.SCHEMA and qualified['status']=='PASS'
    assert qualified['actual_compact_calls']==qualified['saved_guarded_records']==89
    assert qualified['all_original_observed_bytes_identical'] is True
    assert qualified['full_composition_report']==identity(native_report)
    for row in qualified['sources'].values():assert identity(row['path'])==row
    cap=json.loads(capture_report.read_bytes());graph=check_capture_graph(cap)
    fixtures=model.positive_fixtures()
    baseline=model.fixture('ordinary-two-arguments-one-environment','mutation-baseline')
    reuses=[
      model.fixture('ordinary-two-arguments-one-environment','reuse-success'),
      model.fixture('ordinary-two-arguments-one-environment','reuse-current-number-refusal',raw_changes=((112,60),)),
      model.fixture('ordinary-two-arguments-one-environment','reuse-recovery',raw_changes=((112,(1<<32)|59),))]
    assert len(fixtures)==21
    output.mkdir(parents=True,exist_ok=False);store=compact.Store(output)
    sources=set(native.source_paths())|imported_sources()|{Path(__file__).resolve()}
    source_rows={str(p.relative_to(ROOT)):identity(p) for p in sorted(sources)}
    report=dict(schema=SCHEMA,status='FAIL',output=str(output),native_report=identity(native_report),
      compact_qualification=identity(compact_report),capture_host_report=identity(capture_report),capture_host_graph=graph,
      source_inputs=source_rows,capture_calls=[],adapter_calls=[],variants=[],payloads={},
      upstream_capture_invocation='separate host call, actual HIA with C transport double',
      composed_stack_scope='adapter export through ordinary compact preparation',
      single_entry_kernel_owner_stack_proved=False,oracle='new adapter contract model plus same-original-provider-oracle',
      physical_transport_executed=False,physical_page_writes=0,guest_executions=0,actual_image_publication=False,
      default_runtime_adopted=False,runtime_qualified=False,full_linux_acceptance='HOLD')
    capture=CaptureSession(graph,store);adapter=AdapterSession(built['shared_library']['path'],store,'adapter')
    def bind(actual,fixture):
        assert actual['owners_before']==actual['owners_after']
        return model.make_binding(actual['raw'],fixture['context'],actual['work'],fixture['selection'],actual['owners_before'])
    try:
        for i,f in enumerate(fixtures):
            actual=capture.invoke(f['capture']);binding=bind(actual,f)
            adapter.invoke(f['name'],actual['status'],binding,f['packet'],
              descriptor=dict(kind='fixture',fixture_index=i,capture_index=actual['index'],
                expected_generation_source='actual owners-before bytes 272:280'))
        actual=capture.invoke(baseline['capture']);base_capture=actual['index'];base_binding=bind(actual,baseline)
        initial=adapter.invoke('mutation-baseline',actual['status'],base_binding,baseline['packet'],
          descriptor=dict(kind='baseline',capture_index=base_capture,
            expected_generation_source='actual owners-before bytes 272:280'))
        assert initial['status']==0
        baseline_packet=initial['packet'];schedule=model.mutation_schedule(base_binding)
        for i,case in enumerate(schedule):
            binding=model.apply_mutation(base_binding,case)
            status=actual['status'] if case['status_override'] is None else case['status_override']
            adapter.invoke(case['name'],status,binding,baseline_packet,lengths=case['lengths'],
              descriptor=dict(kind='mutation',mutation_index=i,mutation=case,capture_index=base_capture,
                expected_generation_source='actual owners-before bytes 272:280 before explicit recorded mutation'))
        for prepared in qualified['providers']+qualified['controls']:
            row=adapter_variant(built,prepared,output/prepared['name'])
            target=AdapterSession(row['library']['path'],store,'variant-'+row['name'])
            binding=base_binding
            if row['name']=='publish-after-plan-refusal':binding=model.changed(binding,model.SELECT+8,0)
            target.invoke('provider-'+row['name'],0,binding,baseline_packet,provider=row['name'],
              descriptor=dict(kind='provider-variant',capture_index=base_capture,
                candidate_zero=(row['name']=='publish-after-plan-refusal')))
            row.update(calls=target.rows,loaded_complete_text=target.text);report['variants'].append(row)
            write_json(output/'report.json',report)
        start_capture=len(capture.rows);start_adapter=len(adapter.rows)
        for i,f in enumerate(reuses):
            actual=capture.invoke(f['capture'],reuse_work=i>0);binding=bind(actual,f)
            adapter.invoke(f['name'],actual['status'],binding,f['packet'] if i==0 else None,reuse_packet=i>0,
              descriptor=dict(kind='reuse',reuse_index=i,capture_index=actual['index'],
                expected_generation_source='actual owners-before bytes 272:280'))
        cap_rows=capture.rows[start_capture:];adapter_rows=adapter.rows[start_adapter:]
        assert len(cap_rows)==len(adapter_rows)==3
        assert len({tuple(r['root_addresses']) for r in cap_rows})==1
        assert len({tuple(r['actual_addresses']) for r in adapter_rows})==1
        assert cap_rows[1]['result']==((-22)&model.MASK) and adapter_rows[1]['result']==((-22)&model.MASK)
        assert adapter_rows[1]['ready_present'] and not adapter_rows[1]['consumer_allowed']
        assert adapter_rows[0]['consumer_allowed'] and adapter_rows[2]['consumer_allowed']
        for path,row in source_rows.items():assert identity(row['path'])==row
        assert imported_sources()<=sources
        total_adapter=len(adapter.rows)+sum(len(r['calls']) for r in report['variants'])
        report.update(status='PASS',capture_calls=capture.rows,adapter_calls=adapter.rows,payloads=store.entries,
          actual_capture_calls=len(capture.rows),actual_adapter_calls=total_adapter,
          primary_adapter_calls=len(adapter.rows),ordinary_provider_variant_calls=6,
          binding_mutation_cases=len(schedule),capture_transport_events=sum(r['trace']['bytes']//256 for r in capture.rows),
          same_capture_work_and_packet_allocations_reused=True,
          current_error_old_ready_refused=True,all_actual_roots_and_resident_guards_retained=True,
          loaded_capture_text=capture.text,loaded_adapter_text=adapter.text,
          original_compact_qualification_calls=89,original_compact_calls_reexecuted=0,
          full_composition_required_stack_bytes=built['stack']['required_stack_bytes'],
          remaining_peak_bytes=(65536-4096)//3-built['stack']['exports'][native.EXPORT]['with_one_call_return_bytes'])
    except BaseException as error:
        report.update(error=repr(error),capture_calls=capture.rows,adapter_calls=adapter.rows,payloads=store.entries);raise
    finally:write_json(output/'report.json',report)
    print(json.dumps({k:report[k] for k in ('status','actual_capture_calls','actual_adapter_calls','binding_mutation_cases',
      'ordinary_provider_variant_calls','capture_transport_events','full_composition_required_stack_bytes','remaining_peak_bytes')}))
    return report
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--native-report',type=Path,required=True)
    p.add_argument('--compact-report',type=Path,required=True);p.add_argument('--capture-report',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    run(a.native_report.resolve(),a.compact_report.resolve(),a.capture_report.resolve(),a.output.resolve())
if __name__=='__main__':main()
