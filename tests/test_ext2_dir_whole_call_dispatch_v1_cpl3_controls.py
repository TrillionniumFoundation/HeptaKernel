#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Reject corruption of the new, actually observed single-dispatch trace."""
from __future__ import annotations
import argparse,json,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import ext2_dir_whole_call_dispatch_v1_cpl3_observer as observer
import test_ext2_dir_whole_call_dispatch_v1_cpl3 as runner

def controls(report_path,output):
    assert __debug__ and not sys.flags.optimize
    output.mkdir(parents=True,exist_ok=False)
    original=runner.identity(report_path);report=json.loads(report_path.read_bytes())
    assert report['schema']==runner.SCHEMA and report['status']=='PASS'
    runner.verify_sources(report)
    case=next(c for c in observer.cases() if c['name']=='whole-129-records')
    guest=next(g for g in report['guest_results'] if (g['case'],g['board'])==(case['name'],'pc'))
    built=report['builds'][case['name']]
    case=observer.build.apply_user(case,built['user'])
    trace_path,linked_path=Path(guest['trace']['path']),Path(built['linked']['path'])
    assert runner.identity(trace_path)==guest['trace'] and runner.identity(linked_path)==built['linked']
    trace,linked=trace_path.read_bytes(),linked_path.read_bytes()
    forbidden=[]
    def audit(event,args):
        if event in ('subprocess.Popen','ctypes.dlopen'):
            forbidden.append(event);raise AssertionError('saved control attempted native execution')
    sys.addaudithook(audit)
    positive=observer.observe(trace,case,built['binding'],linked)
    assert positive==guest['observation']
    observations,captures=positive['observations'],positive['captures']
    dispatch=next(o for o in observations if o['entry']=='dispatch' and o['transaction']==0)
    entered=next(c for c in captures if c['kind']=='entry' and c['index']==0)
    returned=next(c for c in captures if c['kind']=='return' and c['index']==0)
    final_capture=captures[-1]
    assert positive['transactions'][0]['committed_records']==129
    assert positive['transactions'][0]['continued_batches']>=2
    assert positive['entries']['dispatch']==len(case['frames'])
    assert not positive['intermediate_stage_observations_claimed']
    def root_at(record,name,offset=0):
        row=next(r for r in record['roots'] if r['name']==name)
        assert 0<=offset<row['bytes']
        return row['stream_offset']+offset
    raw=lambda record,offset:root_at(record,'context',32+122880+offset)
    root_bytes=sum(r['bytes'] for r in observations[0]['roots'])
    footer=len(observations)*(256+root_bytes)+len(captures)*(256+160+root_bytes)+256
    assert trace[footer:footer+8]==b'DCOEND02'
    device=footer+256;disk=device+256;native=disk+len(case['image'])+64
    stimulus=native+built['binding']['complete_native_text']['bytes']
    ref=observer.original.reference
    public_address=ref.get(case['frames'][0],80)
    assert case['expected_transactions'][0]['signed_result']==129*24
    query=ref.base.plan_request(public_address+63*24+8,8)
    resolved=ref.usercopy.model(query,case['system'][:65600],bytes(192))
    assert resolved['status']==0 and resolved['prefix']==8
    _,predecessor_page,predecessor_offset,width,*_=resolved['segments'][0];assert width==8
    user_page=ref.usercopy.owner_model(case['system'][:65600])['initial'][0]
    setup=next(row for row in observations if row['entry']=='syscall_start')
    setup_at=setup['stream_offset']+256+root_bytes;assert trace[setup_at:setup_at+8]==b'DCPSET02'
    # The predecessor's intermediate-stage trace positions have no successor
    # equivalents. Check actual original capture and final publication instead.
    locations=[
        ('native-return-header',dispatch['stream_offset']+16),
        ('native-dispatch-action',dispatch['stream_offset']+40),
        ('preserved-public-count',raw(dispatch,88)),
        ('forged-captured-result-before-dispatch',raw(entered,112)),
        ('retained-whole-total',root_at(dispatch,'context',32+80640+32)),
        ('unused-owner-byte',root_at(observations[0],'owner',32+1336191)),
        ('user-page-byte',root_at(dispatch,'physical-0x1803000',32+136)),
        ('capture-frame-pointer',entered['stream_offset']+40),
        ('capture-stack-pointer',entered['stream_offset']+48),
        ('capture-code-selector',entered['stream_offset']+96),
        ('captured-original-count',entered['stream_offset']+256+88),
        ('restored-return-result',returned['stream_offset']+256+112),
        ('restored-nonresult-register',returned['stream_offset']+256+72),
        ('restored-user-rip',returned['stream_offset']+256+120),
        ('cross-batch-predecessor-cookie',root_at(returned,'physical-'+hex(predecessor_page),32+predecessor_offset)),
        ('actual-user-register-store',root_at(final_capture,'physical-'+hex(user_page),32+112)),
        ('native-syscall-setup',setup_at+48),
        ('context-root-canary',root_at(dispatch,'context')),
        ('page-table-present-bit',root_at(dispatch,'tables')),
        ('bottom-stack-guard',root_at(dispatch,'stack-guard')),
        ('complete-final-header',footer+16),
        ('device-context',device),
        ('read-only-device-image',disk+32+1024),
        ('loaded-native-text',native),
        ('loaded-stimulus',stimulus),
        ('final-stack-guard',len(trace)-1)]
    results=[]
    def reject(name,changed):
        try:observer.observe(changed,case,built['binding'],linked)
        except AssertionError:results.append(name)
        else:raise AssertionError(('unrejected control',name))
    for name,offset in locations:
        assert 0<=offset<len(trace);changed=bytearray(trace);changed[offset]^=1
        reject(name,bytes(changed))
    reject('truncated-final-record',trace[:-1])
    reject('unexpected-trailing-byte',trace+b'\x00')
    assert len(results)==28 and not forbidden
    assert runner.identity(report_path)==original and runner.identity(trace_path)==guest['trace']
    runner.verify_sources(report)
    result=dict(status='PASS',rejected=len(results),controls=results,new_native_calls=0,new_guest_executions=0,
        intermediate_stage_observations_claimed=False,report=original)
    runner.write(output/'report.json',result);return result

if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--report',required=True,type=Path)
    parser.add_argument('--output',required=True,type=Path);a=parser.parse_args()
    print(json.dumps(controls(a.report.resolve(),a.output.resolve())))
