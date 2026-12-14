#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check actual exec-start instructions, six-object text, and sealed predecessor."""
from __future__ import annotations
import argparse,json,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:
    raise SystemExit('Exec-start runtime proof requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import build_disk_init_runtime as runtime
import disk_init_exec_start_runtime_build_support as owner

def exec_start_layer(current):
    if current['schema']==owner.SCHEMA:return current
    receipt=current['preserved_exec_start_runtime_report'];raw=Path(receipt['path']).read_bytes()
    assert len(raw)==receipt['bytes'] and owner.sha(raw)==receipt['sha256']
    layer=json.loads(raw);assert layer['schema']==owner.SCHEMA
    return layer

def reject(name,action,controls):
    try:action()
    except (AssertionError,KeyError,ValueError) as error:
        controls.append(dict(name=name,status='REJECT',exception=type(error).__name__))
    else:raise AssertionError(('changed binding accepted',name))

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime-report',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
    report=dict(schema='heptakernel.disk-init-exec-start-runtime-binding-test.v1',
        status='FAIL',native_executions=0,qemu_boots=0,runtime_qualified=False,
        runtime_report=owner.identity(args.runtime_report.resolve()),output=str(out))
    try:
        built=json.loads(args.runtime_report.read_bytes());runtime.verify_runtime(built)
        layer=exec_start_layer(built['native']);owner.verify_build(layer)
        assert layer['schema']==owner.SCHEMA and layer['linked_object_count']==82
        predecessor=owner.read_preserved_runtime(layer);assert predecessor['linked_object_count']==81
        assert layer['object_sha256'][:81]==predecessor['object_sha256']
        gate=layer['exec_start']['graph']['prelink']
        assert (gate['objects'],gate['records'],gate['relocations'],gate['object_capacity'],gate['code'])==(6,11,6,24,0)
        physical=built['physical_binding'];symbols=physical['symbols']
        paths=[Path(built['executable'][key]['path']) for key in ('linked','image')]
        binding=runtime.exec_start_binding(*paths,symbols)
        assert binding==built['native_exec_start_binding']
        views=runtime.exec_start_physical_views(symbols,physical['allocated_load_segments'],physical['resident_roots'])
        assert views==physical['native_exec_start_containment']
        assert views['views']==physical['native_exec_start_views']
        assert runtime.physical_binding(paths[0])==physical
        parsed=[runtime.elf(path.read_bytes()) for path in paths]
        graphs=[owner.exec_start_graph_text_binding(layer,image) for image in parsed]
        assert graphs[0]==graphs[1] and len(graphs[0])==6
        controls=[]
        for name,change in (
            ('missing-predecessor',lambda x:x.pop('preserved_memory_admit_runtime_report')),
            ('predecessor-sha',lambda x:x['preserved_memory_admit_runtime_report'].update(sha256='0'*64)),
            ('predecessor-bytes',lambda x:x['preserved_memory_admit_runtime_report'].update(bytes=x['preserved_memory_admit_runtime_report']['bytes']+1)),
            ('predecessor-path',lambda x:x['preserved_memory_admit_runtime_report'].update(path=str(out/'wrong-report.json'))),
            ('embedded-predecessor',lambda x:x.update(preserved_memory_admit_runtime_native={})),
            ('predecessor-storage',lambda x:x.update(exec_start_predecessor_storage='unchecked-json'))):
            changed=dict(layer);changed['preserved_memory_admit_runtime_report']=dict(layer['preserved_memory_admit_runtime_report'])
            change(changed);reject(name,lambda:owner.read_preserved_runtime(changed),controls)
        args_site=symbols['exec_start_arguments_site'];returned=symbols['exec_start_call_return']
        targets=[('disk-base',args_site+1),('disk-length',args_site+6),
            ('runtime-base',args_site+13),('runtime-length',args_site+18),
            ('late-base',args_site+25),('late-length',args_site+31),
            ('coordinator-target',symbols['exec_start_call_site']+1),
            ('status-class-width',returned),('refusal-branch',returned+4),
            ('pages-handoff-after-success',symbols['exec_start_guard_return']+7),
            ('published-diagnostic-source',symbols['exec_start_refusal']+3),
            ('fatal-sink-branch',symbols['exec_start_refusal']+8)]
        for index,(path,image) in enumerate(zip(paths,parsed,strict=True)):
            original=path.read_bytes();text=image['sections']['.text']
            def corrupt(label,address):
                raw=bytearray(original);offset=text['offset']+address-text['address']
                assert text['offset']<=offset<text['offset']+text['size']
                raw[offset]^=1;target=out/(str(image['bits'])+'-'+label+'.elf')
                target.write_bytes(raw);return target
            for label,address in targets:
                target=corrupt(label,address);pair=list(paths);pair[index]=target
                reject(str(image['bits'])+'-'+label,lambda:runtime.exec_start_binding(*pair,symbols),controls)
            for name,row in graphs[index].items():
                target=corrupt('native-'+name,row['text_base'])
                reject(str(image['bits'])+'-native-'+name,
                    lambda:owner.exec_start_graph_text_binding(layer,runtime.elf(target.read_bytes())),controls)
        def physical_reject(label,changed_symbols=None,changed_loads=None,changed_roots=None):
            reject(label,lambda:runtime.exec_start_physical_views(
                symbols if changed_symbols is None else changed_symbols,
                physical['allocated_load_segments'] if changed_loads is None else changed_loads,
                physical['resident_roots'] if changed_roots is None else changed_roots),controls)
        for name,key in (('startup-location','startup'),('image-offset','elf_file'),
                         ('late-end','exec_start_late_end'),('runtime-alias','exec_fetch_context')):
            changed=dict(symbols);changed[key]+=8;physical_reject(name,changed_symbols=changed)
        for name,size in (('boot',65536),('fault',16384),('syscall',262144),('irq',262144)):
            changed=dict(symbols);changed[name+'_stack']=symbols['startup'];changed[name+'_top']=symbols['startup']+size
            physical_reject('overlap-'+name+'-stack',changed_symbols=changed)
        changed=[dict(row) for row in physical['allocated_load_segments']]
        for row in changed:
            if row['flags']==6:row['flags']=7
        physical_reject('writable-load-permissions',changed_loads=changed)
        changed=[dict(row) for row in physical['resident_roots']]
        for row in changed:
            if row['name']=='startup':row['end']=symbols['exec_start_late_end']+1
        physical_reject('contained-root-end',changed_roots=changed)
        changed=[dict(row) for row in physical['resident_roots']]
        changed.append(dict(name='exec_start_late',start=symbols['startup'],
            end=symbols['exec_start_late_end'],bytes=66792,kind='mutable'))
        physical_reject('overlapping-added-resident-root',changed_roots=changed)
        assert len(controls)==53
        assert owner.identity(args.runtime_report.resolve())==report['runtime_report']
        for key,path in zip(('linked','image'),paths,strict=True):assert owner.identity(path)==built['executable'][key]
        for name,row in built['source_inputs'].items():
            assert owner.identity(ROOT/name)==row
            assert owner.sha((Path(built['output'])/'inputs'/name).read_bytes())==row['sha256']
        report.update(status='PASS',current_runtime_native_object_count=built['native_linked_object_count'],rejected_controls=53,controls=controls,
            native_object_count=82,preserved_predecessor_objects=81,closed_graph_objects=6,
            closed_graph_abi_records=11,closed_graph_relocations=6,gate_capacity=24,
            predecessor_report=layer['preserved_memory_admit_runtime_report'],
            exec_start_binding=binding,physical_views=views,six_object_native_text_binding=graphs[0],
            original_images_and_sources_preserved=True,source_input=owner.identity(Path(__file__).resolve()))
    except BaseException as error:report.update(status='FAIL',error=repr(error));raise
    finally:owner.write_json(out/'report.json',report)
    print(json.dumps({k:report[k] for k in ('status','native_object_count','preserved_predecessor_objects','rejected_controls','qemu_boots')}))

if __name__=='__main__':main()
