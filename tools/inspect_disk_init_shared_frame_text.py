#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Make one immutable, fixed-objdump observation of an existing analysis ELF."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

IMAGE_SHA = 'ecf71046f665cb712d1906c70a9d4d2a0baeed9fbe6ef1ac3fca95cc1d191b0e'
TOOL = Path('/usr/bin/x86_64-linux-gnu-objdump')
TOOL_SHA = '96afb8521834982d0e711b5d6e9785252bf82129fb0106b93a6bd54d83fae11f'


def need(value, message):
    if not value:
        raise ValueError(message)


def identity(raw):
    return dict(bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
        git_blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest())


def save(path, raw):
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open('xb') as stream:
        stream.write(raw)
    path.chmod(0o600)
    need(path.read_bytes()==raw,'complete saved-byte readback')
    return identity(raw)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    need(sys.flags.isolated and sys.flags.no_site and not sys.flags.optimize and __debug__, 'Python -I -S -B')
    need(not args.output.exists(), 'fresh output')
    source=Path(__file__).read_bytes(); image=args.image.read_bytes(); tool=TOOL.read_bytes()
    need(not args.image.is_symlink() and not TOOL.is_symlink()
         and identity(image)['sha256']==IMAGE_SHA and identity(tool)['sha256']==TOOL_SHA,
         'fixed original image/tool')
    args.output.mkdir(parents=True)
    report=dict(schema='heptakernel.shared-frame-objdump-observation.v1',status='STARTED',
        image=identity(image),objdump=identity(tool),observer=identity(source),
        compiler_invocations=0,linker_invocations=0,subject_entries=0,native_libraries_loaded=0,
        source_interpreter_entries=0,provider_entries=0,prelink_entries=0,guest_executions=0,
        readonly_objdump_process_starts=0)
    receipt=args.output/'report.json'
    try:
        report['snapshots']={
            'image':save(args.output/'inputs/analysis.elf',image),
            'tool':save(args.output/'inputs/objdump',tool),
            'observer':save(args.output/'inputs/observer.py',source)}
        argv=[str(TOOL),'-d','-z','-w','-M','intel','--insn-width=16','--section=.text',str((args.output/'inputs/analysis.elf').resolve())]
        report['command']=dict(argv=argv,environment=dict(PATH='',LC_ALL='C'),timeout_seconds=60)
        with (args.output/'objdump.stdout').open('xb') as out,(args.output/'objdump.stderr').open('xb') as err:
            proc=subprocess.Popen(argv,stdin=subprocess.DEVNULL,stdout=out,stderr=err,
                cwd=args.output.resolve(),env=report['command']['environment'],close_fds=True)
            report['readonly_objdump_process_starts']=1
            try:
                proc.wait(timeout=60)
            except BaseException:
                proc.kill();proc.wait();raise
            finally:
                report['command']['exit_code']=proc.returncode
        for name in ('stdout','stderr'):
            path=args.output/('objdump.'+name);path.chmod(0o600);raw=path.read_bytes()
            report[name]=identity(raw);need(path.read_bytes()==raw,'stream readback')
        need(report['command']['exit_code']==0 and report['stderr']['bytes']==0,'objdump refused')
        need(args.image.read_bytes()==image and TOOL.read_bytes()==tool and Path(__file__).read_bytes()==source,
             'original immutable observation inputs changed')
        for name,relative in [('image','inputs/analysis.elf'),('tool','inputs/objdump'),('observer','inputs/observer.py')]:
            need(identity((args.output/relative).read_bytes())==report['snapshots'][name], 'saved observation input changed')
        report['status']='PASS';report['complete_observation_readback']=True
        raw=(json.dumps(report,indent=2,sort_keys=True)+'\n').encode();save(receipt,raw)
        print(json.dumps(dict(status='PASS',report=identity(raw),readonly_objdump_process_starts=1,subject_entries=0),sort_keys=True))
        return 0
    except BaseException as error:
        receipt.unlink(missing_ok=True)
        report.update(status='FAIL',error_type=type(error).__name__,error=str(error))
        raw=(json.dumps(report,indent=2,sort_keys=True)+'\n').encode()
        try:
            save(receipt,raw)
        except BaseException:
            receipt.unlink(missing_ok=True)
            raise
        print(json.dumps(dict(status='FAIL',error=str(error),readonly_objdump_process_starts=report['readonly_objdump_process_starts']),sort_keys=True))
        return 1


if __name__=='__main__':
    raise SystemExit(main())
