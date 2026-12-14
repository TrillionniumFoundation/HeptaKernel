#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Pure-text checks of the pinned QEMU TR cache parser; no native execution."""
from __future__ import annotations
import argparse,hashlib,json,sys
from pathlib import Path
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tests'),str(ROOT/'tools')]
import task_pair_normal_oracle as oracle
SCHEMA='heptakernel.task-pair-tr-cache-text.v1'
ORIGINAL='TR =0020 0000000000151000 00000067 00008900 DPL=0 TSS64-avl\r\n'
EXPECTED=dict(selector=32,base=0x151000,limit=103,flags=0x8900,
    descriptor_type=9,dpl=0,label='TSS64-avl')
def changed(old,new):
    assert ORIGINAL.count(old)==1
    return ORIGINAL.replace(old,new)
def cases():
    good=[
        ('original-crlf',ORIGINAL,EXPECTED),
        ('same-numeric-lf',ORIGINAL.replace('\r\n','\n'),EXPECTED),
        ('surrounding-registers','CPU#0\nRAX=000000000014c000\n'+ORIGINAL+'CR3=000000000014c000\n',EXPECTED),
        ('image-dependent-base',changed('0000000000151000','0000000000251000'),dict(EXPECTED,base=0x251000)),
    ]
    bad=[
        ('missing','CPU#0\nCR3=000000000014c000\n'),
        ('duplicate',ORIGINAL+ORIGINAL),
        ('duplicate-mixed-case',ORIGINAL+ORIGINAL.replace('TR =','tr =')),
        ('embedded-only','not '+ORIGINAL),
        ('missing-equals',changed('TR =','TR ')),
        ('missing-flags',changed('00008900 ','')),
        ('short-selector',changed('0020','020')),
        ('long-selector',changed('0020','00020')),
        ('wrong-selector',changed('0020','0018')),
        ('selector-rpl',changed('0020','0023')),
        ('selector-ldt',changed('0020','0024')),
        ('short-extent',changed('00000067','00000066')),
        ('long-extent',changed('00000067','00000068')),
        ('short-base',changed('0000000000151000','000000000151000')),
        ('nonhex-base',changed('0000000000151000','000000000015100x')),
        ('short-flags',changed('00008900','0008900')),
        ('busy-cache-and-label',changed('00008900','00008b00').replace('TSS64-avl','TSS64-busy')),
        ('busy-numeric-available-label',changed('00008900','00008b00')),
        ('available-numeric-busy-label',changed('TSS64-avl','TSS64-busy')),
        ('not-present',changed('00008900','00000900')),
        ('ordinary-segment-bit',changed('00008900','00009900')),
        ('dpl-one',changed('00008900','0000a900').replace('DPL=0','DPL=1')),
        ('dpl-three',changed('00008900','0000e900').replace('DPL=0','DPL=3')),
        ('dpl-label-inconsistent',changed('DPL=0','DPL=1')),
        ('type-one',changed('00008900','00008100')),
        ('type-ldt',changed('00008900','00008200')),
        ('extra-big-bit',changed('00008900','00408900')),
        ('extra-granularity-bit',changed('00008900','00808900')),
        ('wrong-mode-label',changed('TSS64-avl','TSS32-avl')),
        ('extra-suffix',changed('TSS64-avl','TSS64-avl ignored')),
        ('negative-flags',changed('00008900','-0008900')),
        ('long-flags',changed('00008900','100008900')),
        ('split-line',changed(' DPL=0','\nDPL=0')),
    ]
    assert len(good)==4 and len(bad)==33
    assert len({name for name,_,_ in good}|{name for name,_ in bad})==37
    assert len({text for _,text,_ in good}|{text for _,text in bad})==37
    return good,bad
def check_text():
    good,bad=cases();rows=[]
    for name,text,expected in good:
        actual=oracle.task_register_cache(text)
        assert actual==expected,(name,actual,expected)
        rows.append(dict(name=name,text=text,accepted=True,actual=actual,expected=expected))
    for name,text in bad:
        try:oracle.task_register_cache(text)
        except AssertionError as error:
            rows.append(dict(name=name,text=text,accepted=False,rejection=str(error)))
        else:raise AssertionError(('invalid TR text admitted',name,text))
    return rows

def identity(path):
    p=Path(path).resolve();raw=p.read_bytes()
    return dict(path=str(p),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())
def source_inputs():
    return {str(p.relative_to(ROOT)):identity(p) for p in
        (Path(__file__).resolve(),Path(oracle.__file__).resolve())}
def write_json(path,value):
    Path(path).write_text(json.dumps(value,sort_keys=True,indent=2)+'\n')
def build(output):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    before=source_inputs()
    for name in before:
        target=output/'inputs'/name;target.parent.mkdir(parents=True,exist_ok=True)
        target.write_bytes((ROOT/name).read_bytes())
    rows=check_text()
    write_json(output/'cases.json',rows)
    assert source_inputs()==before
    report=dict(schema=SCHEMA,status='PASS',source_inputs=before,
        accepted_text_cases=4,rejected_text_cases=33,
        fixed_qemu_commit='98f88efe8f07067667b8d9b1a5ce9551d34036c1',
        original_run_id=49410446648,original_artifact_id=16816879800,
        original_qmp_member='build/task-pair-normal-guests/guests/pc/p0-s0-e60/qmp.jsonl',
        original_register_text_sha256='e86499380dd3ce08511f18486f6a8ae62f335dc8591f201542c044d1196a699b',
        displayed_TR_flags=0x8900,hidden_cache_type=9,live_GDT_type_required_separately=11,
        source_scope='Two direct parser-test sources; the enclosing guest receipt binds its complete source closure.',
        memory_descriptor_checks_executed=False,
        new_compiler_invocations=0,new_native_subject_entries=0,new_guest_executions=0,
        new_fault_executions=0,new_protected_memory_probes=0,new_modified_machine_code_executions=0,
        runtime_qualified=False,bounded_task_pair_runtime_qualified=False,full_linux_acceptance='HOLD')
    report['output_files']={str(p.relative_to(output)):identity(p)
        for p in sorted(output.rglob('*')) if p.is_file()}
    write_json(output/'report.json',report)
    return report
def verify(output):
    output=Path(output).resolve();p=output/'report.json';original=p.read_bytes()
    report=json.loads(original)
    assert report['schema']==SCHEMA and report['status']=='PASS'
    assert (report['accepted_text_cases'],report['rejected_text_cases'])==(4,33)
    assert (report['displayed_TR_flags'],report['hidden_cache_type'],report['live_GDT_type_required_separately'])==(0x8900,9,11)
    assert report['fixed_qemu_commit']=='98f88efe8f07067667b8d9b1a5ce9551d34036c1'
    assert report['source_inputs']==source_inputs()
    for name in report['source_inputs']:
        assert (output/'inputs'/name).read_bytes()==(ROOT/name).read_bytes()
    assert set(report['output_files'])=={str(p.relative_to(output))
        for p in output.rglob('*') if p.is_file() and p!=output/'report.json'}
    for name,row in report['output_files'].items():
        assert identity(output/name)==row
    assert json.loads((output/'cases.json').read_bytes())==check_text()
    for key in ('new_compiler_invocations','new_native_subject_entries','new_guest_executions',
                'new_fault_executions','new_protected_memory_probes','new_modified_machine_code_executions'):
        assert report[key]==0
    assert report['memory_descriptor_checks_executed'] is report['runtime_qualified'] is report['bounded_task_pair_runtime_qualified'] is False
    assert report['full_linux_acceptance']=='HOLD' and p.read_bytes()==original
    return dict(status='PASS',accepted_text_cases=4,rejected_text_cases=33,
        new_compiler_invocations=0,new_native_subject_entries=0,new_guest_executions=0)
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    choice=parser.add_mutually_exclusive_group(required=True)
    choice.add_argument('--output',type=Path);choice.add_argument('--verify',type=Path)
    args=parser.parse_args()
    result=verify(args.verify) if args.verify is not None else build(args.output)
    print(json.dumps(result,sort_keys=True))
if __name__=='__main__':main()
