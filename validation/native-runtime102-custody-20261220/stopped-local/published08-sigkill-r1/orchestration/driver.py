#!/usr/bin/env python3
"""Execute the published 08 runtime102 image build, full reread and normal guest gate."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time

BASE=Path(__file__).resolve().parent
REPO=BASE.parent/'HeptaKernel-native08'
EXPECTED='08d57414db984fce69e5bd028c38cb8b01abc1bd'
assert subprocess.check_output(['git','-C',str(REPO),'rev-parse','HEAD'],text=True).strip()==EXPECTED
assert subprocess.check_output(['git','-C',str(REPO),'status','--porcelain'])==b''
profiles=json.loads((BASE/'profiles-execution.json').read_bytes())
assert len(profiles)==12 and all(row['exit_code']==0 for row in profiles.values())
assert json.loads((BASE/'core/bootstrap-report.json').read_bytes())['status']=='PASS'
assert json.loads((BASE/'kernel-r2/kernel-bootstrap-report.json').read_bytes())['status']=='PASS'
OUTPUT=REPO/'build/native102-published08-local-r1'
OUTPUT.mkdir(parents=True,exist_ok=False)
environment={**os.environ,'PATH':str(BASE/'e2fsprogs/sbin')+':'+os.environ.get('PATH',''),'LC_ALL':'C'}
producer_paths={
    'core-compiler':BASE/'core/native-compiler','kernel-compiler-dir':BASE/'kernel-r2',
    'views-compiler-dir':BASE/'views','subviews-compiler-dir':BASE/'subviews',
    'disjoint-compiler-dir':BASE/'disjoint','capture-compiler-dir':BASE/'capture',
    'user-frame-compiler-dir':BASE/'frame','irq-compiler-dir':BASE/'irq',
    'vm-views-compiler-dir':BASE/'vm-views','user-views-compiler-dir':BASE/'user-views',
    'anoncall-compiler-dir':BASE/'anoncall','bootcall-compiler-dir':BASE/'bootcall',
    'compact-compiler-dir':BASE/'compact','timercall-compiler-dir':BASE/'timercall'}
arguments=[value for name,path in producer_paths.items() for value in ['--'+name,str(path)]]
image=OUTPUT/'image'
qemu=BASE/'qualified-qemu/runtime'
jobs=[('build',[sys.executable,'-I','-S','-B',str(REPO/'tools/build_disk_init_timer_activate_runtime.py'),
    *arguments,'--output',str(image)]),
    ('verify',[sys.executable,'-I','-S','-B',str(REPO/'tools/build_disk_init_timer_activate_runtime.py'),
    '--verify-only',str(image/'report.json')]),
    ('guests',[sys.executable,'-I','-S','-B',str(REPO/'tests/test_disk_init_timer_activate_guest.py'),
    '--runtime-report',str(image/'report.json'),'--qemu',str(qemu/'run-qemu'),
    '--qemu-binary',str(qemu/'usr/bin/qemu-system-x86_64'),'--output',str(OUTPUT/'normal-guests')])]
report=dict(source_commit=EXPECTED,status='RUNNING',stages=[],producer_paths={k:str(v) for k,v in producer_paths.items()})
def save():
    (OUTPUT/'execution.json').write_text(json.dumps(report,indent=2,sort_keys=True)+'\n')
save()
try:
    for name,command in jobs:
        started=time.monotonic()
        print(json.dumps(dict(event='started',stage=name,command=command)),flush=True)
        with (OUTPUT/(name+'.log')).open('xb') as log:
            p=subprocess.run(command,cwd=REPO,env=environment,stdout=log,stderr=subprocess.STDOUT,
                             timeout=3600 if name=='verify' else 7200)
        row=dict(name=name,command=command,exit_code=p.returncode,elapsed_seconds=time.monotonic()-started)
        report['stages'].append(row);save()
        print(json.dumps(dict(event='completed',**row)),flush=True)
        if p.returncode:
            raise RuntimeError('stage failed: '+name)
    guest=json.loads((OUTPUT/'normal-guests/report.json').read_bytes())
    assert guest['status']=='PASS' and guest['boots']==14 and guest['normal_guest_campaign_qualified'] is True
    report.update(status='PASS',guest_boots=guest['boots'],actual_syscalls=guest['actual_syscalls'],
        completed_returns=guest['completed_returns'],runtime_qualified=guest['runtime_qualified'],
        full_runtime_matrix_qualified=guest['full_runtime_matrix_qualified'],full_linux_acceptance=guest['full_linux_acceptance'])
except BaseException as exc:
    report.update(status='FAIL',error=repr(exc))
    raise
finally:
    save()
print(json.dumps({k:v for k,v in report.items() if k not in ['stages','producer_paths']},sort_keys=True),flush=True)
