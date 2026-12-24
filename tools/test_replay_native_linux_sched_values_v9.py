#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Extended aggregate replay rejection on disposable copies only."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys
ROOT=Path(__file__).resolve().parents[1]
RUNNER=Path('tools/replay_native_linux_sched_values_v9.py')
def main():
    p=argparse.ArgumentParser();p.add_argument('--compiler',type=Path,required=True);p.add_argument('--build',type=Path,required=True);a=p.parse_args()
    compiler=a.compiler.resolve();dest=a.build.resolve();assert ROOT not in dest.parents and dest!=ROOT
    dest.mkdir(parents=True,exist_ok=True);assert not any(dest.iterdir())
    result=[]
    def reject(label,target,args,expected):
        r=subprocess.run([sys.executable,str(target),*args],capture_output=True,timeout=60)
        assert r.returncode!=0 and expected in r.stderr.decode(errors='replace'),(label,r.stderr.decode(errors='replace'))
        result.append({'case':label,'rejected':True});(dest/(label+'.stderr')).write_bytes(r.stderr)
    reject('wrong_compiler',ROOT/RUNNER,['--compiler','/bin/true','--build',str(dest/'wrong')],'assert sha(compiler.read_bytes())==PIN')
    reject('partial_sources',ROOT/RUNNER,['--compiler',str(compiler),'--build',str(dest/'partial'),'--rt-original',str(ROOT)],'supply all ten original dirs')
    dirty=dest/'dirty';dirty.mkdir();(dirty/'sentinel').write_text('keep')
    reject('dirty_destination',ROOT/RUNNER,['--compiler',str(compiler),'--build',str(dirty)],'fresh empty build directory required')
    assert (dirty/'sentinel').read_text()=='keep'
    paths=set([RUNNER,Path('tools/replay_native_linux_sched_values.py')])
    for glob in ('src/linux_sched_*.hepta','tests/test_linux_sched_*_native.py',
        'compatibility/native-linux-sched-*-source-lock.json','validation/native-linux-sched-*/receipt.json'):
        paths.update(x.relative_to(ROOT) for x in ROOT.glob(glob) if x.is_file())
    for folder in (ROOT/'tests/linux_reference').glob('sched_*_locked'):
        paths.update(x.relative_to(ROOT) for x in folder.rglob('*') if x.is_file())
    for label in ['extension_receipt_mismatch','extension_fixture_mismatch']:
        copy=dest/label/'repo';copy.mkdir(parents=True)
        for path in sorted(paths):
            target=copy/path;target.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(ROOT/path,target)
        if label=='extension_receipt_mismatch':
            victim=copy/'validation/native-linux-sched-entity-place-rebase-chain-v1-20261224/receipt.json'
            r=json.loads(victim.read_text());r['comparison_cases']+=1;victim.write_text(json.dumps(r,sort_keys=True,indent=2)+'\n')
            expected="['comparison_cases']"
        else:
            victim=copy/'tests/linux_reference/sched_lag_locked/entity-place.c'
            victim.write_bytes(victim.read_bytes()+b'\n')
            expected='sha(d),blob(d)'
        reject(label,copy/RUNNER,['--compiler',str(compiler),'--build',str(dest/label/'build')],expected)
    receipt={'status':'PASS','negative_controls':result,'all_changes_disposable':True,'live_scheduler_calls':0,'deployment':False}
    (dest/'negative-report.json').write_text(json.dumps(receipt,sort_keys=True,indent=2)+'\n');print(json.dumps(receipt,sort_keys=True))
if __name__=='__main__':main()
