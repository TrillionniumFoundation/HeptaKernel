#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Actual guard outcomes for existing fixed numeric supplied literal graph, fail closed."""
import argparse,json,re,tempfile,subprocess,shutil,os
from pathlib import Path
from linux_string_native_v1 import ROOT,sha,COMPILER_SHA
from linux_string_move_native_v1 import link
import linux_scanf_numeric_literal_values_native_v1 as value
import linux_priority_arrays_stack_v1 as sm
HOST=ROOT/'tests/fixtures/linux_scanf_numeric_literal_stack_v1/consumer.c'
OLD=ROOT/'validation/native-linux-scanf-numeric-literal-values-v1-20261224/report.json'
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',required=True,type=Path);p.add_argument('--report',required=True,type=Path);a=p.parse_args();assert sha(a.compiler.read_bytes())==COMPILER_SHA
    assert shutil.disk_usage(ROOT).free>=int(5.3*(1<<30))+2097152 and os.statvfs(ROOT).f_favail>=70000
    assert sha(Path(sm.__file__).read_bytes())=='5f830831cffe837864993d80c06dd074a22d91d9f04bf8ae59a229c4756f8dbf'
    old=json.loads(OLD.read_text())
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp);_,g=value.hbuild(a.compiler,d)
        assert g==old['graph']
        objs=[d/(r['module']+'.o') for r in g['modules']]
        sm.NAMES={s for r in g['modules'] for s in r['exports']}
        fncount=sum(len(re.findall(rb'^fn ',(ROOT/'src'/(r['module']+'.hepta')).read_bytes(),re.M)) for r in g['modules'])
        exe=d/'guard';sm.run('cc','-std=gnu11','-O2','-pthread',HOST,'-ldl','-o',exe)
        rs=[]
        for order,lib in [('forward',d/'ordinary-lib.so'),('reverse',link(d,objs[::-1],'reverse.so'))]:
            try:static=sm.analyze(lib,fncount)
            except (AssertionError,ValueError,IndexError,RuntimeError) as e:static={'status':'STATIC_ANALYSIS_HOLD','reason':str(e)}
            guards=[]
            for i in range(9):
                p=subprocess.run(['sh','-c','ulimit -c 0;exec "$@"','guard',str(exe),str(lib),str(i)],capture_output=True,timeout=10)
                if p.returncode:guards.append({'case':i,'status':'ACTUAL_GUARD_HOLD','returncode':p.returncode,'stderr_sha256':sha(p.stderr),'stderr':p.stderr.decode(errors='replace')[:500] if p.returncode!=-11 else ''})
                else:
                    r=json.loads(p.stdout);assert r=={'status':'PASS','case':i,'actual_stack_bytes':16384,'caller_reserve_bytes_verified':4096,'actual_guard_faults':2};guards.append(r)
            rs.append(dict(order=order,linked_sha256=sha(lib.read_bytes()),static=static,guards=guards))
        q=dict(status='ACTUAL_STACK_RESULTS',scope='existing eight exact ordinary fixed numeric supplied-literal graph only; local guarded stack and input/output; no production or kernel',old_receipt_sha256=sha(OLD.read_bytes()),host_sha256=sha(HOST.read_bytes()),unchanged_decoder_sha256=sha(Path(sm.__file__).read_bytes()),results=rs,actual_pass=sum(x['status']=='PASS' for r in rs for x in r['guards']),full_linux='HOLD')
        a.report.parent.mkdir(parents=True,exist_ok=True);a.report.write_text(json.dumps(q,sort_keys=True,indent=2)+'\n');print(q['actual_pass'],[r['static'].get('reason') for r in rs],[[x.get('returncode',0) for x in r['guards']] for r in rs])
if __name__=='__main__':main()
