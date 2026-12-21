#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Exercise saved-CLOEXEC transport binding and rejection of altered records."""
from __future__ import annotations
import argparse,copy,hashlib,importlib,json,sys,time
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Evidence checks require assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import complete_disk_init_ioctl_cloexec_evidence as completion

def main():
    p=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    for name in ('source-root','saved-report','interruption-report','output'):p.add_argument('--'+name,type=Path,required=True)
    args=p.parse_args()
    for name,value in vars(args).items():setattr(args,name,value.resolve())
    output=args.output;output.mkdir(parents=True,exist_ok=False)
    h=completion.load_helpers();original=h.identity(args.saved_report);raw=args.saved_report.read_bytes();saved=json.loads(raw)
    interrupted=json.loads(args.interruption_report.read_bytes())
    result=dict(schema='heptakernel.cloexec-saved-completion-controls.v1',status='FAIL',
        saved_report=original,driver=h.identity(__file__),completion=h.identity(completion.__file__),
        helper=h.identity(h.__file__),original_native_verifier_executed=False,
        saved_evidence_qualified=False,new_native_calls=0,new_guest_boots=0,positive=[],negative=[])
    def save():h.write(output/'report.json',result)
    save()
    def reject(name,fn):
        try:fn()
        except (AssertionError,KeyError,ValueError,TypeError,IndexError) as e:
            result['negative'].append(dict(name=name,refused=True,error=type(e).__name__))
        else:raise AssertionError(('altered saved evidence was accepted',name))
    try:
        rows=completion.validate_report(saved);completion.validate_interruption(interrupted,original)
        sys.path[:0]=[str(args.source_root/'tests'),str(args.source_root/'tools')]
        consumer=importlib.import_module('test_disk_init_ioctl_cloexec_runtime')
        assert consumer.ROOT==args.source_root
        native=json.loads(Path(saved['runtime_report']['path']).read_bytes())
        symbols=native['physical_binding']['symbols'];del native
        for row in rows:
            case=args.saved_report.parent/row['case']['name']
            launch=h.verify_launch(case,row,saved)
            program=h.verify_program(case,row,saved,consumer)
            qmp=h.verify_qmp(case,row,consumer.support,symbols,row['machine']['user_memory_dump_prediction']['physical_pages'])
            result['positive'].append(dict(case=row['case']['name'],launch=launch,program=program,qmp=qmp))
        mutations=[
            ('filtered-workload',lambda v:v.update(development_filtered=True)),
            ('already-passing-origin',lambda v:v.update(status='PASS')),
            ('omitted-case',lambda v:v['results'].pop()),
            ('duplicate-case',lambda v:v['results'].__setitem__(1,copy.deepcopy(v['results'][0]))),
            ('changed-board',lambda v:v['results'][0]['case'].update(board='microvm')),
            ('changed-ram',lambda v:v['results'][0]['case'].update(ram_mib=32)),
            ('boolean-native-count',lambda v:v.update(native_object_count=True)),
            ('boolean-host-count',lambda v:v.update(privileged_host_executions=False)),
            ('changed-native-count',lambda v:v.update(native_object_count=103)),
            ('host-privilege-claim',lambda v:v.update(privileged_host_executions=1)),
            ('guest-mutation',lambda v:v.update(live_guest_memory_modified=True)),
            ('observer-quota',lambda v:v.update(runtime_syscall_quota=True)),
            ('missing-tool-closure',lambda v:v.update(tools={})),
            ('escaping-source',lambda v:v['source_inputs'].update({'../escape.py':{}})),
            ('changed-case-image',lambda v:v['results'][0]['runtime_image'].update(sha256='0'*64)),
            ('failed-case',lambda v:v['results'][0].update(status='FAIL')),
            ('boolean-machine-return',lambda v:v['results'][0]['machine'].update(returncode=False)),
            ('guest-command-error',lambda v:v['results'][0]['machine'].update(error='failed')),
            ('boolean-syscall-count',lambda v:v['results'][0]['observations'].update(actual_syscalls=True)),
            ('changed-return-count',lambda v:v['results'][0]['observations'].update(completed_returns=42))]
        for name,change in mutations:
            value=copy.deepcopy(saved);change(value);reject(name,lambda v=value:completion.validate_report(v))
        for name,change in [
            ('no-cancellation',lambda v:v['process_status'].update(cancelled=False)),
            ('timeout-instead-of-cancel',lambda v:v['process_status'].update(timed_out=True)),
            ('changed-cancel-nonce',lambda v:v['cancel_request'].update(launch_nonce='different')),
            ('invented-cancel-actor',lambda v:v.update(cancellation_actor_identified=True)),
            ('successful-original-process',lambda v:v['process_status'].update(exit_code=0)),
            ('changed-original-receipt',lambda v:v['original_report'].update(sha256='f'*64))]:
            value=copy.deepcopy(interrupted);change(value);reject(name,lambda v=value:completion.validate_interruption(v,original))
        transcript=args.saved_report.parent/'pc-a/qmp.jsonl'
        records=[json.loads(line) for line in transcript.read_bytes().splitlines()]
        requests=[i for i,r in enumerate(records) if r['kind']=='request']
        responses=[i for i,r in enumerate(records) if r['kind']=='response' and 'id' in r['value']]
        human=next(i for i in requests if records[i]['value']['execute']=='human-monitor-command')
        def change_request(v,command):v[requests[1]]['value'].update(execute=command)
        def change_hmp(v,text):v[human]['value']['arguments']['command-line']=text
        cases=[
            ('write-register',lambda v:change_hmp(v,'set $rax = 1')),
            ('load-memory',lambda v:change_hmp(v,'memsave 0x0 4 "/tmp/read.bin"')),
            ('device-injection',lambda v:change_request(v,'device_add')),
            ('missing-final-response',lambda v:v.pop()),
            ('missing-final-quit',lambda v:v.__delitem__(slice(requests[-1],None))),
            ('boolean-request-id',lambda v:v[requests[0]]['value'].update(id=True)),
            ('mismatched-response-id',lambda v:v[responses[0]]['value'].update(id=99)),
            ('boolean-response-id',lambda v:v[responses[0]]['value'].update(id=True)),
            ('floating-response-id',lambda v:v[responses[0]]['value'].update(id=1.0)),
            ('qemu-version-drift',lambda v:v[0]['value']['QMP']['version']['qemu'].update(minor=2)),
            ('backward-clock',lambda v:v[1].update(monotonic_ns=0)),
            ('error-response',lambda v:v[responses[0]]['value'].update(error={'class':'GenericError'}))]
        for index,(name,change) in enumerate(cases):
            value=copy.deepcopy(records);change(value);path=output/f'altered-qmp-{index}.jsonl'
            path.write_text(''.join(json.dumps(row,sort_keys=True)+'\n' for row in value))
            reject(name,lambda q=path:h.parse_qmp(q))
        assert len(result['positive'])==8 and len(result['negative'])==38
        assert args.saved_report.read_bytes()==raw and h.identity(args.saved_report)==original
        result.update(status='PASS',positive_cases=8,negative_controls=38,
            complete_original_transport_bound=True,original_report_unchanged=True,
            full_native_qualification_still_required=True)
    except BaseException as exc:result['error']=repr(exc);raise
    finally:save()
    print(json.dumps({k:result[k] for k in ('status','positive_cases','negative_controls',
        'new_native_calls','new_guest_boots','saved_evidence_qualified')}))
if __name__=='__main__':main()
