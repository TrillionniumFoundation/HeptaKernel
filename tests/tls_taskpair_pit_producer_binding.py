#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind complete saved PIT images to their independently qualified producers.

The original saved verifier remains mandatory. This additional gate rebuilds
the expected role/order selection from its five producer reports; the saved
image cannot nominate a different self-consistent native object set.
"""
from __future__ import annotations
import argparse,importlib,json,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT),str(ROOT/'tests'),str(ROOT/'tools')]
if not __debug__:raise SystemExit('Assertions required')
RUNNERS={
    'heptakernel.tls-taskpair-pit-v3-guest.v1':'test_tls_taskpair_pit_v3_guest',
    'heptakernel.tls-taskpair-pit-wait-v4-guest.v1':'test_tls_taskpair_pit_wait_v4_guest',
}


def composition(report,reports,runner):
    typed,raw=runner.objects(reports)
    roles=runner.prior.native.ROLES
    expected_original=[typed[role] for role in roles]
    assert len(expected_original)==11 and len(raw)==10
    rows={}
    for name,image in report['images'].items():
        admission=image['admission'];order=admission['graph']['order']
        assert sorted(order)==list(range(11)),('complete original native gate order',name)
        assert admission['original_order']==expected_original,('qualified native role identities',name)
        expected=[expected_original[i] for i in order]+raw
        assert image['objects']==expected,('qualified complete native composition',name)
        assert image['bindings']['complete_object_count']==len(expected)==21
        rows[name]=dict(original_roles=list(roles),native_link_order=order,
            typed_objects=expected_original,raw_terminal_objects=raw,
            complete_ordered_objects=expected,whole_objects=21,
            admission_objects=11,admission_records=57,admission_calls=21,
            expected_composition_derived_from_qualified_reports=True)
    return rows


def verify(path):
    path=Path(path).resolve();report=json.loads(path.read_bytes())
    assert report['schema'] in RUNNERS and report['status']=='PASS'
    runner=importlib.import_module(RUNNERS[report['schema']])
    original=runner.verify(path)
    assert original['status']=='PASS' and original['new_guest_executions']==0
    assert set(report['images'])==set(runner.cases()),'complete declared case matrix required'
    assert len(report['boards'])==2 and set(report['boards'])=={'pc','q35'}
    assert original['saved_executions']==len(runner.cases())*2
    reports={name:json.loads(Path(row['path']).read_bytes()) for name,row in report['reports'].items()}
    rows=composition(report,reports,runner)
    return dict(schema='heptakernel.tls-pit-qualified-producer-binding.v1',status='PASS',
        original_report=runner.identity(path),original_saved_verifier=original,
        original_runner=runner.identity(runner.__file__),checker=runner.identity(__file__),
        qualified_reports=report['reports'],images=rows,complete_images=len(rows),
        complete_object_bindings=len(rows)*21,new_subject_executions=0,new_guest_executions=0,
        original_source_and_saved_gates_preserved=True,
        default_runtime_connected=False,full_linux_acceptance='HOLD')


def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--report',type=Path,required=True)
    p.add_argument('--output',type=Path);args=p.parse_args();result=verify(args.report)
    if args.output:
        args.output.parent.mkdir(parents=True,exist_ok=True)
        args.output.write_text(json.dumps(result,sort_keys=True,indent=2)+'\n')
    print(json.dumps({k:result[k] for k in ('schema','status','complete_images',
        'complete_object_bindings','new_subject_executions','new_guest_executions')},sort_keys=True))


if __name__=='__main__':main()
