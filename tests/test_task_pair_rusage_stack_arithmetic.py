#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Decode arithmetic fixtures and check stack effects; execute no fixture."""
from pathlib import Path
import argparse,json,shutil,sys
if sys.flags.optimize or not __debug__:raise SystemExit('Assertions required')
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/'tools'),str(ROOT/'tests')]
import check_task_pair_rusage_normal_stacks as proof
def run(output):
    output=Path(output).resolve();output.mkdir(parents=True,exist_ok=False);rows=[]
    binding=proof.source_binding();decoder=Path(shutil.which('objdump')).resolve()
    inputs={str(p):proof.stack.identity(p) for p in (Path(__file__),decoder)}
    cases=[('',True),('48f7d0',True),('48f7f1',True),('48f7d048f7f1',True),('48f7f148f7f1',True)]
    cases += [(h,False) for h in ['48f7f0','48f7f2','48f7f4','48f7f5','49f7f4','f7f1','66f7f1','f6f1',
        '48f731','48f7f9','48f7d4','48f7d5','49f7d4','48f710','f7d0','48f7f14881ec00000100']]
    for index,(body,wanted) in enumerate(cases):
        raw=bytes.fromhex('554889e54883ec20'+body+'c9c3');path=output/(str(index)+'.bin');path.write_bytes(raw)
        code=proof.stack.decode(raw,0x100000,decoder)
        a=proof.NativeAnalyzer(code,[(0x100000,0x100000+len(raw))],{},-1,65536);error=None;bound=None
        try:bound=a.function(0x100000)
        except proof.ProofError as e:error=str(e)
        assert (error is None)==wanted,(index,error)
        if wanted:
            assert bound['bytes']==40 and bound['return_sites']==1 and not bound['calls']
            assert len(a.arithmetic_trap_sites)==body.count('48f7f1')
        assert path.read_bytes()==raw
        rows.append(dict(index=index,body=body,expected=wanted,error=error,bound=bound,
            fixture=proof.stack.identity(path),division_traps=sorted(a.arithmetic_trap_sites)))
    assert proof.source_binding()==binding and all(proof.stack.identity(p)==r for p,r in inputs.items())
    result=dict(status='PASS',accepted=5,rejected=16,cases=rows,fixture_executions=0,
        native_subject_entries=0,guest_executions=0,source_binding=binding,inputs=inputs)
    (output/'report.json').write_text(json.dumps(result,sort_keys=True,indent=2)+'\n');return result
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--output',type=Path,required=True)
    r=run(p.parse_args().output);print(json.dumps({k:r[k] for k in ('status','accepted','rejected','fixture_executions')}))
