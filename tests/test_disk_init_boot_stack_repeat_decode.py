#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Bind old/new objdump REP spellings to identical stack-neutral machine code."""
from __future__ import annotations
import argparse
from dataclasses import replace
import json
from pathlib import Path
import shutil
import sys

if sys.flags.optimize or not __debug__:
    raise SystemExit('Repeat decode qualification requires assertions')
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import check_disk_init_boot_stack as stack

BASE=0x100000
HEAD=bytes.fromhex('55 48 89 e5')
TAIL=bytes.fromhex('c9 c3')
CASES=(
    ('movsq','f3 48 a5','movs QWORD PTR es:[rdi],QWORD PTR ds:[rsi]',
                       'movs QWORD PTR [rdi],QWORD PTR [rsi]'),
    ('stosq','f3 48 ab','stos QWORD PTR es:[rdi],rax','stos QWORD PTR [rdi],rax'),
    ('stosb','f3 aa','stos BYTE PTR es:[rdi],al','stos BYTE PTR [rdi],al'),
    ('movsb','f3 a4','movs BYTE PTR es:[rdi],BYTE PTR ds:[rsi]',
                   'movs BYTE PTR [rdi],BYTE PTR [rsi]'),
)
UNMODELED=(
    ('repne-stosb','f2 aa'),
    ('stosw','f3 66 ab'),
    ('stosb-address32','67 f3 aa'),
    ('scasb','f3 ae'),
    ('scasq','f3 48 af'),
    ('cmpsb','f3 a6'),
    ('cmpsq','f3 48 a7'),
    ('movsw','f3 66 a5'),
)

def analyze(instructions,raw):
    analyzer=stack.Analyzer(instructions,[(BASE,BASE+len(raw))],{},-1,65536)
    result=analyzer.function(BASE)
    assert result['bytes']==8 and result['return_sites']==1
    assert len(analyzer.functions)==1 and not result['calls']
    return result

def run(output):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False)
    decoder=Path(shutil.which('objdump') or '').resolve();assert decoder.is_file()
    inputs={str(p.relative_to(ROOT)):stack.identity(p) for p in stack.source_paths()}
    decoder_id=stack.identity(decoder);policy=stack.load_policy()
    report=dict(schema='heptakernel.boot-stack-repeat-decode.v1',status='FAIL',
        source_inputs=inputs,decoder=decoder_id,native_executions=0,guest_executions=0,
        fixed_stack_bytes=65536,minimum_capacity_multiple=3,additional_reserve_bytes=4096)
    passed=[];rejected=[]
    try:
        for name,hexraw,old,new in CASES:
            raw=HEAD+bytes.fromhex(hexraw)+TAIL
            decoded=stack.decode(raw,BASE,decoder)
            repeated=decoded[BASE+len(HEAD)]
            assert repeated.raw==bytes.fromhex(hexraw) and repeated.operation=='rep'
            actual=analyze(decoded,raw)
            passed.append(dict(name=name+'-actual-decoder',raw=hexraw,
                operands=repeated.operands,maximum_stack_bytes=actual['bytes']))
            for label,operands in (('explicit-segments',old),('implicit-segments',new)):
                changed=dict(decoded);changed[repeated.address]=replace(repeated,operands=operands)
                measured=analyze(changed,raw)
                assert measured==actual
                passed.append(dict(name=name+'-'+label,raw=hexraw,
                    operands=operands,maximum_stack_bytes=measured['bytes']))
            for other,_,old_other,new_other in CASES:
                if other==name:continue
                for label,operands in (('explicit',old_other),('implicit',new_other)):
                    changed=dict(decoded);changed[repeated.address]=replace(repeated,operands=operands)
                    try:analyze(changed,raw)
                    except stack.ProofError as error:
                        assert str(error)=='unmodeled repeated instruction'
                        rejected.append(dict(name=name+'-mismatch-'+other+'-'+label,reason=str(error)))
                    else:raise AssertionError('mismatched repeat bytes/operands accepted')
        for name,hexraw in UNMODELED:
            raw=HEAD+bytes.fromhex(hexraw)+TAIL
            decoded=stack.decode(raw,BASE,decoder)
            try:analyze(decoded,raw)
            except stack.ProofError as error:
                assert 'unmodeled repeated instruction' in str(error) or 'unsupported instruction' in str(error)
                rejected.append(dict(name=name,raw=hexraw,reason=str(error)))
            else:raise AssertionError(('unmodeled repeated encoding accepted',name))
        assert len(passed)==12 and len(rejected)==32
        assert len({row['name'] for row in passed+rejected})==44
        assert stack.load_policy()==policy
        assert all(stack.identity(ROOT/name)==row for name,row in inputs.items())
        assert stack.identity(decoder)==decoder_id
        report.update(status='PASS',positive_controls=len(passed),rejected_controls=len(rejected),
            positive_results=passed,rejection_results=rejected,
            source_tool_and_policy_inputs_unchanged=True)
    except BaseException as error:
        report.update(error=repr(error));raise
    finally:(output/'report.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
    return report

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True)
    report=run(parser.parse_args().output)
    print(json.dumps({name:report[name] for name in ('status','positive_controls',
        'rejected_controls','native_executions','guest_executions')}))
if __name__=='__main__':main()
