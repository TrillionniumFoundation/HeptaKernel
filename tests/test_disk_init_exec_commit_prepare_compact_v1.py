#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compare compact ordinary HIA against all frozen R3 guarded observations."""
from __future__ import annotations
import argparse,ctypes as C,gzip,json,re,struct,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1];sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import disk_init_exec_commit_prepare_compact_v1_build_support as native
import disk_init_exec_capture_prepare_v1_build_support as composition
import test_disk_init_exec_commit_prepare_v1 as original
sha,identity,write_json=native.sha,native.identity,native.write_json
SCHEMA='heptakernel.disk-init-exec-commit-prepare-compact-host.v1'
R,CX,P,G=160,122880,390704,64
class Store:
    def __init__(self,output):
        self.output=output;self.root=output/'payloads';self.root.mkdir();self.entries={}
    def put(self,raw):
        raw=bytes(raw);digest=sha(raw)
        if digest not in self.entries:
            path=self.root/(digest+'.bin.gz');path.write_bytes(gzip.compress(raw,mtime=0))
            self.entries[digest]=dict(sha256=digest,bytes=len(raw),file=identity(path))
        return self.entries[digest]
def loaded_text(library,fn,path,export=native.EXPORT):
    parsed=native.elf(Path(path).read_bytes());section=parsed['sections']['.text'];symbol=parsed['symbols'][export]
    base=C.cast(fn,C.c_void_p).value-symbol['value']+section['address']
    raw=C.string_at(base,section['size']);assert raw==section['data']
    return dict(bytes=len(raw),sha256=sha(raw),complete_loaded_text_unchanged=True)
def altered_source(name):
    if name=='header-rsp-from-phdr':
        return original.joint.mutate_function(native.SOURCE.read_bytes(),'kp_publish',
          b'const() {"value":13512}',b'const() {"value":13504}')
    assert name=='publish-after-plan-refusal'
    raw=native.SOURCE.read_bytes()
    pattern=rb'branch (v[0-9]+) validate\(plan_p\) forward\((v[0-9]+)\)'
    assert len(re.findall(pattern,raw))==1
    raw=re.sub(pattern,rb'branch \1 validate(plan_p) control_publish(plan_p)',raw)
    body=re.search(rb'^fn '+native.EXPORT.encode()+rb'\([\s\S]*?^end$',raw,re.M)
    assert body and body[0].count(b'block forward(code:u64)')==1
    changed=body[0].replace(b'block forward(code:u64)',
      b'block control_publish(control_packet:mutbuf)\n  control_status:u64 = call(control_packet) {"function":"kp_publish"}\n  ret(control_status)\nblock forward(code:u64)')
    return raw[:body.start()]+changed+raw[body.end():]
def variant(built,reference,directory):
    directory.mkdir();name=reference['name'];role=reference['role']
    if name in original.PROVIDERS:
        oldrole,source=original.altered_source(name);assert oldrole==role
        row=reference['object'];assert row['source_sha256']==sha(source)
        obj=native.copied_object(row,directory/'object')
    else:
        assert role=='caller';source=altered_source(name)
        obj=native.compile_source(directory/'object',Path(built['compilers']['disjoint']['path']),source,name=name)
    objects=dict(built['objects']);objects[role]=obj
    for r,row in objects.items():native.inspect_object(row,r)
    gate=directory/'admission';gate.mkdir()
    graph=native.unified.admit_and_link(Path(built['compilers']['core']['path']),gate,
      [Path(objects[r]['path']) for r in native.ROLES],exported=native.EXPORT,
      expected_object_sha256=[objects[r]['object_sha256'] for r in native.ROLES])
    library=graph['linked']['path']
    return dict(name=name,role=role,object=obj,objects=objects,graph=graph,library=identity(library),
      native_text_binding=native.text_bindings(objects,library),stack=native.measure_stack(library),
      gate_files={name:identity(gate/name) for name in ('bundle.bin','gate-output.bin','gate-workspace.bin')},
      reference_variant_name=reference['name'],reference_library=reference['library'])
def invoke(library,rows,fixtures,seed,store,*,provider=None,match=True,label='baseline'):
    lib=C.CDLL(str(library));fn=getattr(lib,native.EXPORT);fn.argtypes=[C.c_void_p,C.c_uint64]*3;fn.restype=C.c_uint64
    text_before=loaded_text(lib,fn,library)
    buffers=[C.create_string_buffer(n+2*G) for n in (R,CX,P)];observations=[];previous=None
    for index,(old,f) in enumerate(zip(rows,fixtures,strict=True)):
        assert old['index']==index and old['name']==f['name'] and old['lengths']==list(f['lengths'])
        old_before=Path(old['buffers_before']['path']).read_bytes();old_after=Path(old['buffers_after']['path']).read_bytes()
        assert identity(old['buffers_before']['path'])==old['buffers_before']
        assert identity(old['buffers_after']['path'])==old['buffers_after']
        saved_before=original.split(old_before);saved_after=original.split(old_after)
        code,predicted=original.prediction(f['before'],f['lengths'],provider)
        expected=[before[:G]+raw+before[-G:] for before,raw in zip(saved_before,predicted,strict=True)]
        assert old['expected_result']==code and old['complete_match'] is match
        assert (old['result']==code and saved_after==expected) is match
        assert saved_after[:2]==saved_before[:2]
        for root,raw in enumerate(f['before']):
            if root==2 and f['reuse_packet']:
                assert previous is not None and buffers[root].raw==previous[root]
                full=previous[root][:G+original.INPUT]+raw[original.INPUT:original.PLAN]+previous[root][G+original.PLAN:]
                assert full==saved_before[root]
                C.memmove(C.addressof(buffers[root])+G+original.INPUT,
                          raw[original.INPUT:original.PLAN],original.PLAN-original.INPUT)
            else:
                full=original.guarded(raw,seed,f['name']+f'-root{root}');assert full==saved_before[root]
                C.memmove(C.addressof(buffers[root]),full,len(full))
        before=[bytes(b.raw) for b in buffers];assert before==saved_before
        arguments=[v for b,n in zip(buffers,f['lengths'],strict=True) for v in (C.addressof(b)+G,n)]
        actual=int(fn(*arguments));after=[bytes(b.raw) for b in buffers]
        addresses=[C.addressof(b)+G for b in buffers]
        intervals=sorted((a-G,a+n+G) for a,n in zip(addresses,(R,CX,P),strict=True))
        assert all(a[1]<=b[0] for a,b in zip(intervals,intervals[1:]))
        observations.append(dict(index=index,name=f['name'],category=f['category'],lengths=list(f['lengths']),
          reuse_packet=f['reuse_packet'],result=actual,oracle_result=code,oracle_match=match,
          reference_before=old['buffers_before'],reference_after=old['buffers_after'],reference_result=old['result'],
          before=[store.put(x) for x in before],after=[store.put(x) for x in after],
          actual_addresses=addresses,actual_whole_roots_and_resident_guards=True,
          identical_to_original_observed_bytes=(actual==old['result'] and after==saved_after),readonly_raw_context_unchanged=(after[:2]==before[:2])))
        write_json(store.output/(label+'-calls.json'),observations)
        assert actual==old['result'] and after==saved_after,(f['name'],actual,old['result'])
        assert after[:2]==before[:2]
        for a,b in zip(before,after,strict=True):assert a[:G]==b[:G] and a[-G:]==b[-G:]
        previous=after
    assert loaded_text(lib,fn,library)==text_before
    return dict(calls=observations,loaded_complete_text=text_before)
def run(native_report,composition_report,frozen_report,output):
    built=native.verify(json.loads(native_report.read_bytes()))
    linked=composition.verify(json.loads(composition_report.read_bytes()))
    assert linked['prepare_report']==identity(native_report)
    assert linked['stack']['required_stack_bytes']<=65536
    old=json.loads(frozen_report.read_bytes());assert old['schema']==original.SCHEMA and old['status']=='PASS'
    assert (old['native_calls'],old['provider_native_calls'],old['control_native_calls'],old['saved_guarded_records'])==(83,4,2,89)
    assert identity(old['native_report']['path'])==old['native_report']
    original.native.verify(json.loads(Path(old['native_report']['path']).read_bytes()))
    for row in old['providers']+old['controls']:original.verify_altered(
      json.loads(Path(old['native_report']['path']).read_bytes()),row)
    assert [r['name'] for r in old['providers']]==list(original.PROVIDERS)
    assert [r['name'] for r in old['controls']]==list(original.CONTROLS)
    output.mkdir(parents=True,exist_ok=False);store=Store(output)
    seed=bytes.fromhex(old['seed']);fixtures=original.planned(seed);assert len(fixtures)==83
    report=dict(schema=SCHEMA,status='FAIL',output=str(output),seed=seed.hex(),
      native_report=identity(native_report),full_composition_report=identity(composition_report),
      frozen_host_report=identity(frozen_report),cases=[],providers=[],controls=[],
      oracle='same-original-oracle',original_native_calls_reexecuted=0,guest_executions=0,
      physical_page_writes=0,actual_image_publication=False,default_runtime_adopted=False,runtime_qualified=False,
      full_linux_acceptance='HOLD')
    try:
        data=invoke(built['shared_library']['path'],old['cases'],fixtures,seed,store)
        report['cases']=data['calls'];report['loaded_complete_text']=data['loaded_complete_text']
        baseline=next(f for f in fixtures if f['name']=='baseline')
        refusal=next(f for f in fixtures if f['name']=='plan-argv')
        for group,match in [('providers',True),('controls',False)]:
            for reference in old[group]:
                row=variant(built,reference,output/reference['name'])
                challenge=refusal if row['name']=='publish-after-plan-refusal' else baseline
                data=invoke(row['library']['path'],reference['calls'],[challenge],seed,store,
                  provider=row['name'] if match else None,match=match,label=row['name'])
                row.update(data);row['status']='PASS' if match else 'DETECTED'
                report[group].append(row);write_json(output/'report.json',report)
        sources=set(native.source_paths())|set(composition.source_paths())|{Path(__file__).resolve()}
        for module in tuple(sys.modules.values()):
            name=getattr(module,'__file__',None)
            if name:
                path=Path(name).resolve()
                if path.is_relative_to(ROOT) and path.suffix=='.py':sources.add(path)
        report.update(status='PASS',native_calls=83,provider_native_calls=4,control_native_calls=2,
          actual_compact_calls=89,saved_guarded_records=89,all_original_observed_bytes_identical=True,
          same_packet_allocation_reused=True,whole_roots_and_resident_guards_observed=True,
          observed_bytes=89*2*(R+CX+P+6*G),sources={str(p.relative_to(ROOT)):identity(p) for p in sorted(sources)},
          payloads=store.entries)
    except BaseException as error:
        report.update(error=repr(error),payloads=store.entries);raise
    finally:write_json(output/'report.json',report)
    print(json.dumps({k:report[k] for k in ('status','actual_compact_calls','saved_guarded_records','observed_bytes',
      'all_original_observed_bytes_identical','original_native_calls_reexecuted')}))
    return report
def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--native-report',type=Path,required=True)
    p.add_argument('--composition-report',type=Path,required=True);p.add_argument('--frozen-report',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    run(a.native_report.resolve(),a.composition_report.resolve(),a.frozen_report.resolve(),a.output.resolve())
if __name__=='__main__':main()
