#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Complete saved heap replay plus semantic corruption refusal controls."""
from __future__ import annotations
import argparse,copy,json,sys,traceback
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
if not __debug__ or sys.flags.optimize:raise SystemExit('Saved verification requires assertions')
import run_disk_init_prepared_heap_guest_v1 as campaign
s=campaign.support
SCHEMA='heptakernel.prepared-heap-saved-replay.v1'

def mutate_dump(result,name,offset,output):
    row=result['machine']['dumps'][name]
    raw=bytearray(Path(row['file']['path']).read_bytes())
    assert 0<=offset<len(raw),(name,offset,len(raw))
    raw[offset]^=1
    path=output/(name+'.bin');path.write_bytes(raw)
    row['file']=s.identity(path)
    assert row['bytes']==len(raw)

def controls(report,output):
    by_name={r['case']['name']:r for r in report['results']}
    symbols=report['view']['physical_binding']['symbols']
    kernel=symbols['__kernel_start'];system=symbols['system_context']
    specifications=[
        ('heap-page-first-byte','pc-read-cross-page','prepared-heap-frame-0',0),
        ('heap-page-tail-guard','pc-read-cross-page','prepared-heap-frame-1',4095),
        ('cpl3-zero-read-witness','pc-load-store','allocated-user-data2',24),
        ('cpl3-post-copy-checksum','pc-read-cross-page','allocated-user-data2',64+24),
        ('cpl3-reallocated-zero-witness','pc-release-reuse','allocated-user-data2',128+24),
        ('full-syscall-return-record','pc-write-prefix','allocated-user-data0',512+3*160+112),
        ('copy-request-direction','pc-read-cross-page','kernel-memory',system+79448+16-kernel),
        ('copy-plan-prefix','pc-read-cross-page','kernel-memory',system+79512+40-kernel),
        ('private-copied-prefix','pc-write-prefix','kernel-memory',system+79312+128-kernel),
        ('heap-break-state','pc-load-store','kernel-memory',system+784-kernel),
        ('write-committed-file-byte','pc-write-cross-page','kernel-memory',system+70112+784-kernel),
        ('refusal-preserved-cursor','pc-read-bad-fd','kernel-memory',system+70112+400-kernel),
    ]
    rows=[]
    for label,case_name,dump,offset in specifications:
        target=output/label;target.mkdir()
        result=copy.deepcopy(by_name[case_name])
        # All writes, including observer output, stay outside successful cases.
        row=result['machine']['dumps']['kernel-memory']
        target_kernel=target/'kernel-memory.bin'
        target_kernel.write_bytes(Path(row['file']['path']).read_bytes())
        row['file']=s.identity(target_kernel)
        mutate_dump(result,dump,offset,target)
        try:campaign.inspect_case(result,report,target)
        except AssertionError as error:
            rows.append(dict(name=label,status='REJECTED',reason=repr(error),
                dump=dump,offset=offset,artifact_identities_refreshed=True,
                semantic_comparison_reached=True,new_guest_executions=0))
        else:raise AssertionError(('mutated saved evidence was accepted',label))
    label='forbidden-drive-transport';target=output/label;target.mkdir()
    result=copy.deepcopy(by_name['pc-load-store'])
    result['machine']['command'].extend(['-drive','file=unqualified'])
    try:campaign.inspect_case(result,report,target)
    except AssertionError as error:
        rows.append(dict(name=label,status='REJECTED',reason=repr(error),new_guest_executions=0))
    else:raise AssertionError('unqualified transport accepted')
    for label,key,value in (
        ('old-build-reader-credit','remote_original_build_reader_reexecuted',True),
        ('default-adoption-credit','default_runtime_integrated',True),
        ('inherited-guest-credit','old_prepared_guest_credit_inherited',True),
    ):
        changed=copy.deepcopy(report);changed[key]=value
        try:campaign.verify_inputs(changed)
        except AssertionError as error:
            rows.append(dict(name=label,status='REJECTED',reason=repr(error),new_guest_executions=0))
        else:raise AssertionError(('incorrect authority credit accepted',label))
    assert len(rows)==16 and all(r['status']=='REJECTED' for r in rows)
    return rows

def run(args):
    output=args.output.resolve();output.mkdir(parents=True,exist_ok=False)
    before=s.identity(args.report)
    report=json.loads(args.report.read_bytes())
    result=dict(schema=SCHEMA,status='FAIL',original_report=before,
        new_guest_executions=0,subject_native_calls=0,hia_compiler_invocations=0,
        full_linux_acceptance='HOLD',default_runtime_integrated=False,
        remote_original_build_reader_reexecuted=False)
    s.write_json(output/'report.json',result)
    try:
        assert report['mode']=='full'
        replay=campaign.read_saved(args.report,output/'replay-observations')
        result['saved_replay']=replay
        result['controls']=controls(report,output)
        campaign.verify_inputs(report)
        # Mutated copies never substitute for original successful evidence.
        for case in report['results']:
            for row in case['machine']['dumps'].values():
                assert s.identity(row['file']['path'])==row['file']
        assert s.identity(args.report)==before
        result.update(status='SAVED_REPLAY_PASS',replayed_guests=replay['replayed_guests'],
            completed_returns=replay['completed_returns'],rejected_controls=len(result['controls']),
            original_report_unchanged=True,all_original_dumps_unchanged=True,
            heap_cpl3_load_store_qualified=True,heap_backed_scalar_usercopy_qualified=True,
            historical_runtime120_full_build_replay_claimed=False)
    except BaseException as error:
        result['error']=repr(error);(output/'failure.txt').write_text(traceback.format_exc());raise
    finally:s.write_json(output/'report.json',result)
    return result

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--report',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    args=p.parse_args();result=run(args)
    print(json.dumps({k:result[k] for k in ('schema','status','replayed_guests','completed_returns','rejected_controls')}))
