#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Static-only reproduction of the exact previously observed bounded fill decoder refusal."""
import argparse,hashlib,json,subprocess,tempfile
from pathlib import Path
import linux_priority_arrays_stack_v1 as stack
R=Path(__file__).resolve().parents[1]
V=R/'validation/native-linux-string-fill-rolling-static-hold-v1-20261225'
def sha(b):return hashlib.sha256(b).hexdigest()
def run(*a,**kw):return subprocess.run([str(x) for x in a],check=True,capture_output=True,**kw).stdout
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--compiler',required=True,type=Path);ap.add_argument('--report',required=True,type=Path);a=ap.parse_args();c=a.compiler.resolve()
    assert sha(c.read_bytes())=='f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07'
    decoder=R/'tests/linux_priority_arrays_stack_v1.py';assert sha(decoder.read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
    old=R/'src/linux_string_write_v1.hepta';new=V/'candidate.HOLD.hepta.txt'
    pins=[(old,'b5c26211525df553f343f7e983e990dd3c5d9aa418996efa469238f7f226379a','7745d8615ddb1c0885b0686f6bc24823cc1e6e61c2e6f95c633085c2202e2410'),(new,'80c4ae6520e99c0fd5d6f9f3ea75835ddaea43e154f7eec2fd7eb97cbdf1e502','7e0baac706e916b60be6ad4db1a27afabbbc70931133098ce3944d3074ffeeb7')]
    stack.NAMES={'native_linux_memset_v1','native_linux_memset16_v1','native_linux_memset32_v1','native_linux_memset64_v1','native_linux_memcpy_v1'}
    results=[]
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp)
        for p,s,o in pins:
            b=p.read_bytes();assert sha(b)==s
            raw=run(c,input=b,env={'PATH':''});assert raw==run(c,input=b,env={'PATH':''}) and sha(raw)==o
            obj=d/(p.stem+'.o');obj.write_bytes(raw);so=d/(p.stem+'.so')
            run('ld','-shared','-Bsymbolic','-z','noexecstack','--no-undefined',obj,'-o',so)
            try:stack.analyze(so,6)
            except AssertionError as e:assert e.args[0]==('unknown opcode',['cld','jbe','rep']),e
            else:raise AssertionError('Historical refusal unexpectedly changed; do not execute either object')
            results.append(dict(source=p.relative_to(R).as_posix(),source_sha256=s,object_sha256=o,static='HOLD_FIXED_DECODER_UNCOVERED_OPCODES',unknown=['cld','jbe','rep'],strict_stack_bound=None,cold_object_equal=True))
    out=dict(status='HOLD_UNCHANGED_FIXED_DECODER',compiler_sha256=sha(c.read_bytes()),decoder_sha256=sha(decoder.read_bytes()),results=results,actual_candidate_calls=0,actual_guard_calls=0,actual_cost_calls=0,scope='Ordinary user-owned copied byte fill only; actual original and candidate independently compiled twice then static refused. No execution, no interpretation of missing decoder opcodes as unsafe or safe, no whitelist change, no production.')
    a.report.write_text(json.dumps(out,indent=2,sort_keys=True)+'\n')
if __name__=='__main__':main()
