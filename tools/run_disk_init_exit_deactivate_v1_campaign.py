#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Build104, run both guest producers, and replay both in fresh processes."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time

ROOT=Path(__file__).resolve().parents[1]

def identity(path):
    path=Path(path).resolve();raw=path.read_bytes()
    return dict(path=str(path),bytes=len(raw),sha256=hashlib.sha256(raw).hexdigest())

def main():
    parser=argparse.ArgumentParser(description=__doc__,allow_abbrev=False)
    for name in ('output','baseline-report','compiler','qemu','qemu-binary'):
        parser.add_argument('--'+name,type=Path,required=True)
    args=parser.parse_args();output=args.output.resolve();output.mkdir(parents=True,exist_ok=True)
    destination=output/'campaign.json'
    if destination.exists():raise ValueError('Campaign receipt already exists')
    report=dict(schema='heptakernel.exit-deactivate-v1-campaign.v1',status='RUNNING',output=str(output),
        orchestrator=identity(__file__),commands=[],physical_pages_released=0,post_deactivation_cpl3_fault_tests=0)
    def save():destination.write_text(json.dumps(report,indent=2,sort_keys=True,allow_nan=False)+'\n')
    def start(label,argv):
        out=(output/(label+'.stdout')).open('xb');err=(output/(label+'.stderr')).open('xb')
        record=dict(label=label,command=list(map(str,argv)),cwd=str(output),started_monotonic_ns=time.monotonic_ns())
        process=subprocess.Popen(record['command'],cwd=output,stdout=out,stderr=err,env=dict(os.environ,TMPDIR=str(output)))
        report['commands'].append(record);save()
        return process,out,err,record
    def finish(job):
        process,out,err,record=job
        try:code=process.wait(timeout=1000)
        except BaseException:
            process.kill();process.wait(timeout=10);raise
        finally:out.close();err.close()
        record.update(returncode=code,finished_monotonic_ns=time.monotonic_ns(),
            stdout=identity(out.name),stderr=identity(err.name));save()
        print(json.dumps(dict(stage=record['label'],returncode=code)),flush=True)
        return code
    try:
        build=output/'build-r1'
        job=start('build',[sys.executable,'-I','-B',ROOT/'tools/build_disk_init_exit_deactivate_v1.py',
            '--baseline-report',args.baseline_report,'--compiler',args.compiler,'--output',build])
        if finish(job):raise ValueError('Build failed')
        kinds={'guest':'test_guest_disk_init_exit_deactivate_v1.py','controls':'test_guest_disk_init_exit_deactivate_v1_controls.py'}
        jobs=[start(kind,[sys.executable,'-I','-B',ROOT/'tests'/tool,'--runtime-report',build/'report.json',
            '--qemu',args.qemu,'--qemu-binary',args.qemu_binary,'--output',output/(kind+'-r1')]) for kind,tool in kinds.items()]
        results=[finish(job) for job in jobs]
        if any(results):raise ValueError('Guest producer failed')
        jobs=[start('fresh-'+kind,[sys.executable,'-I','-B',ROOT/'tests'/tool,
            '--verify-report',output/(kind+'-r1')/'report.json']) for kind,tool in kinds.items()]
        if any([finish(job) for job in jobs]):raise ValueError('Fresh-process replay failed')
        report.update(status='PASS',reports={name:identity(output/name/'report.json') for name in ('build-r1','guest-r1','controls-r1')})
    except BaseException as error:report.update(status='FAIL',error=repr(error));raise
    finally:save()

if __name__=='__main__':main()
