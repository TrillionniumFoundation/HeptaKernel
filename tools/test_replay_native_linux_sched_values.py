#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Negative controls for aggregate ordinary scheduler replay; edits disposable copies only."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
RUNNER=Path('tools/replay_native_linux_sched_values.py')
FIRST=[
    RUNNER,
    Path('src/linux_sched_nice_values_v1.hepta'),
    Path('tests/test_linux_sched_nice_values_v1_native.py'),
    Path('tests/linux_reference/sched_nice_locked/core-tables.c'),
    Path('tests/linux_reference/sched_nice_locked/prio.h'),
    Path('compatibility/native-linux-sched-nice-v1-source-lock.json'),
    Path('validation/native-linux-sched-nice-v1-20261224/receipt.json'),
]
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True)
    p.add_argument('--build',type=Path,required=True);a=p.parse_args()
    compiler=a.compiler.resolve();out=a.build.resolve()
    assert ROOT not in out.parents and out!=ROOT
    out.mkdir(parents=True,exist_ok=True);assert not any(out.iterdir())
    results=[]
    def reject(label,args,target,expected):
        proc=subprocess.run([sys.executable,str(target),*args],capture_output=True,timeout=60)
        assert proc.returncode!=0,(label,proc.stdout.decode())
        error=proc.stderr.decode(errors='replace')
        assert expected in error,(label,error)
        (out/(label+'.stderr')).write_text(error)
        results.append({'case':label,'rejected':True})
    reject('wrong_compiler',['--compiler','/bin/true','--build',str(out/'bad-compiler')],ROOT/RUNNER,'assert sha(compiler.read_bytes())==PIN')
    reject('partial_original',['--compiler',str(compiler),'--build',str(out/'partial-original'),'--nice-original',str(ROOT)],ROOT/RUNNER,'supply all original source dirs')
    nonempty=out/'nonempty';nonempty.mkdir();(nonempty/'sentinel').write_text('keep')
    reject('nonempty_build',['--compiler',str(compiler),'--build',str(nonempty)],ROOT/RUNNER,'fresh empty build directory required')
    assert (nonempty/'sentinel').read_text()=='keep'
    for label in ['receipt_mismatch','fixture_mismatch']:
        copy=out/label/'repo';copy.mkdir(parents=True)
        for path in FIRST:
            target=copy/path;target.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(ROOT/path,target)
        if label=='receipt_mismatch':
            victim=copy/FIRST[-1];receipt=json.loads(victim.read_text());receipt['comparison_cases']+=1
            victim.write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
            expected="['comparison_cases']"
        else:
            victim=copy/Path('tests/linux_reference/sched_nice_locked/core-tables.c')
            victim.write_bytes(victim.read_bytes().replace(b'88761',b'88762',1))
            expected='assert (len(data),sha(data),blob(data))'
        reject(label,['--compiler',str(compiler),'--build',str(out/label/'build')],copy/RUNNER,expected)
    receipt={'status':'PASS','negative_controls':results,'all_changes_disposable':True,'live_scheduler_calls':0,'deployment':False}
    (out/'negative-receipt.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n')
    print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
