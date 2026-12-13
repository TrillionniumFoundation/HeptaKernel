#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Check the memory-start layer's exact predecessor receipt without new execution."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit("Receipt verification requires assertions")
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import disk_init_memory_start_runtime_build_support as native

def bound_json(receipt):
    path=Path(receipt['path']).resolve()
    raw=path.read_bytes()
    assert receipt==dict(path=str(path),bytes=len(raw),sha256=native.sha(raw))
    return json.loads(raw)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--runtime-report',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    report_path=args.runtime_report.resolve()
    outer_id=native.identity(report_path)
    runtime=json.loads(report_path.read_bytes())
    assert runtime['status']=='BUILT' and runtime['runtime_qualified'] is False
    current=runtime['native']
    assert runtime['native_linked_object_count']==current['linked_object_count']>=80
    built=current if current['schema']==native.SCHEMA else bound_json(current['preserved_memory_start_runtime_report'])
    assert built['schema']==native.SCHEMA and built['linked_object_count']==80
    output=args.output.resolve()
    output.mkdir(parents=True,exist_ok=False)
    result=dict(schema='heptakernel.memory-start-receipt-controls.v1',status='FAIL',
        current_runtime_native_objects=current['linked_object_count'],target_layer_native_objects=80,
        runtime_report=outer_id,controls=[],new_native_executions=0,new_guest_executions=0,
        full_linux_acceptance='HOLD')
    path=output/'report.json'
    def save():native.write_json(path,result)
    save()
    try:
        native.verify_build(built)
        original=native.read_preserved_runtime(built)
        receipt=built['preserved_exec_prepare_runtime_report']
        sources={str(p.relative_to(ROOT)):native.identity(p) for p in
                 (Path(__file__).resolve(),Path(native.__file__).resolve())}
        for name,identity in sources.items():
            assert runtime['source_inputs'][name]==identity
        result.update(source_inputs=sources,predecessor_report=receipt,
            predecessor_native_objects=original['linked_object_count'],
            no_embedded_predecessor_native_dict=True,
            ordinary_graph_objects=5,ordinary_graph_abi_records=10,ordinary_graph_rel32_calls=5)
        def refuses(label,candidate,check=native.read_preserved_runtime):
            try:check(candidate)
            except (AssertionError,ValueError,KeyError,OSError) as error:
                result['controls'].append(dict(name=label,rejected=True,exception=type(error).__name__))
            else:raise AssertionError('Accepted altered receipt/projection: '+label)
        for field,value in (('sha256','0'*64),('bytes',receipt['bytes']+1),
                            ('path',str(output/'wrong-predecessor.json'))):
            changed=dict(built)
            changed['preserved_exec_prepare_runtime_report']={**receipt,field:value}
            refuses('predecessor-'+field,changed)
        changed=dict(built)
        changed['preserved_exec_prepare_runtime_native']={}
        refuses('embedded-predecessor-reintroduced',changed)

        shadow=output/'changed-count'
        child=shadow/'exec-prepare-runtime'
        child.mkdir(parents=True)
        altered=dict(original)
        altered.update(output=str(child),linked_object_count=80)
        altered_path=child/'report.json'
        native.write_json(altered_path,altered)
        changed=dict(built)
        changed.update(output=str(shadow),preserved_exec_prepare_runtime_report=native.identity(altered_path))
        refuses('fresh-hash-wrong-predecessor-count',changed)

        changed=dict(built)
        changed['object_sha256']=list(built['object_sha256'])
        changed['object_sha256'][0]='0'*64
        refuses('changed-original-object-prefix',changed,native.verify_build)
        changed=dict(built)
        changed['elf_preparation_owned_by_hia']=False
        refuses('changed-inherited-semantic-field',changed,native.verify_build)
        assert len(result['controls'])==7
        assert native.identity(receipt['path'])==receipt
        assert native.identity(report_path)==outer_id
        for name,identity in sources.items():assert native.identity(ROOT/name)==identity
        result.update(status='PASS',rejected_controls=7,original_files_unchanged=True,
            all_original_fields_and_source_object_prefix_bound=True,
            predecessor_json_bytes=receipt['bytes'],
            malformed_receipt_copy=native.identity(altered_path))
    except BaseException as error:
        result['error']=repr(error)
        raise
    finally:save()
    print(json.dumps(dict(status=result['status'],rejected_controls=result['rejected_controls'],
        target_layer_native_objects=80,new_native_executions=0,new_guest_executions=0)))

if __name__=='__main__':
    main()
